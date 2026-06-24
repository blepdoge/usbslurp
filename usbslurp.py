import argparse
import csv
import ctypes
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

import win32evtlog

USB_IDS_URL = "http://www.linux-usb.org/usb.ids"
DB_FILE = "usb_ids_cache.txt"
CUSTOM_DB_FILE = "custom_usb.ids"


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def update_usb_database():
    """Syncs the canonical DB and generates a custom override template if missing."""
    if not os.path.exists(CUSTOM_DB_FILE):
        print(f"[*] Generating local override file: {CUSTOM_DB_FILE}")
        with open(CUSTOM_DB_FILE, "w", encoding="utf-8") as f:
            f.write("# Custom Forensic USB ID Overrides\n")
            f.write(
                "# Format matches standard usb.ids: 4-hex-char VID, followed by tab+4-hex-char PID\n\n"
            )

    if not os.path.exists(DB_FILE):
        print("[*] Local master database missing. Syncing with linux-usb.org...")
        try:
            req = urllib.request.Request(
                USB_IDS_URL, headers={"User-Agent": "Mozilla/5.0"}
            )
            with (
                urllib.request.urlopen(req) as response,
                open(DB_FILE, "wb") as out_file,
            ):
                out_file.write(response.read())
            print("[+] Master database cache successfully populated.")
        except Exception as e:
            print(f"[-] Master database fetch blocked: {e}.")


def search_db_file(file_path, target_vid, target_pid=None):
    """Worker function that parses a specific formatted text file using regex."""
    if not os.path.exists(file_path):
        return None, None

    vendor_name, product_name = None, None
    current_vendor = None

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            clean_line = line.rstrip()
            if not clean_line or clean_line.startswith("#"):
                continue

            # Match Vendor line
            vendor_match = re.match(r"^([0-9a-fA-F]{4})\s+(.+)$", clean_line)
            if vendor_match:
                current_vendor = vendor_match.group(1).lower()
                if current_vendor == target_vid:
                    vendor_name = vendor_match.group(2).strip()
                    if not target_pid:
                        break
                continue

            # Match Product line
            if clean_line.startswith("\t") and not clean_line.startswith("\t\t"):
                if current_vendor == target_vid and target_pid:
                    product_match = re.match(r"^\t([0-9a-fA-F]{4})\s+(.+)$", clean_line)
                    if product_match:
                        current_pid = product_match.group(1).lower()
                        if current_pid == target_pid:
                            product_name = product_match.group(2).strip()
                            break

    return vendor_name, product_name


def lookup_usb_db(target_vid, target_pid=None):
    """Master lookup that checks canonical data, then falls back to custom overrides."""
    target_vid = target_vid.lower().strip()
    target_pid = target_pid.lower().strip() if target_pid else None

    # Pass 1: Query the canonical linux-usb.org database
    v_main, p_main = search_db_file(DB_FILE, target_vid, target_pid)

    # Pass 2: If canonical missed the Vendor OR missed the Product, check custom file
    if not v_main or (target_pid and not p_main):
        v_custom, p_custom = search_db_file(CUSTOM_DB_FILE, target_vid, target_pid)

        # Merge results (Custom data fills in the missing gaps)
        v_final = v_main if v_main else v_custom
        p_final = p_main if p_main else p_custom
        return v_final, p_final

    return v_main, p_main


def parse_hardware_ids(device_str):
    """Universal extractor that works on raw EVTX strings and Registry paths alike."""
    vid_match = re.search(r"VID_([0-9A-Fa-f]{4})", device_str, re.IGNORECASE)
    pid_match = re.search(r"PID_([0-9A-Fa-f]{4})", device_str, re.IGNORECASE)
    return (
        vid_match.group(1).upper() if vid_match else None,
        pid_match.group(1).upper() if pid_match else None,
    )


def interpret_device(device_str):
    vid, pid = parse_hardware_ids(device_str)
    raw_serial = device_str.split("\\")[-1] if "\\" in device_str else device_str

    # Clean up subsystem trailing identifiers if present (e.g., MI_00 layouts)
    clean_serial = raw_serial.split("&")[0] if "&" in raw_serial else raw_serial

    if not vid:
        return "Unknown Class Device", f"Path Target: {clean_serial[:20]}"

    brand, model = lookup_usb_db(vid, pid)
    if not brand:
        brand, _ = lookup_usb_db(vid)

    brand_resolved = brand if brand else f"Unknown Brand (VID: {vid})"
    model_resolved = model if model else f"Generic Device Profile (PID: {pid})"

    return brand_resolved, f"{model_resolved} [S/N: {clean_serial[:18]}]"


def process_universal_timeline(offline_file=None, output_csv=None):
    update_usb_database()

    pnp_query = "*[System[(EventID=400 or EventID=410 or EventID=420)]]"
    raw_events = []

    try:
        if offline_file:
            print(f"[*] Parsing offline evidence file: {offline_file}")
            # NEW: EvtQueryFilePath tells Windows we are reading a dead file, not a live channel
            flags = win32evtlog.EvtQueryFilePath | win32evtlog.EvtQueryReverseDirection
            handle = win32evtlog.EvtQuery(offline_file, flags, pnp_query, None)
        else:
            print("[*] Interrogating live local PnP configuration channels...")
            # Default: Querying the live machine
            flags = (
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
            )
            handle = win32evtlog.EvtQuery(
                "Microsoft-Windows-Kernel-PnP/Configuration", flags, pnp_query, None
            )

        while True:
            try:
                events = win32evtlog.EvtNext(handle, 10)
                if not events:
                    break
                for event in events:
                    raw_events.append(event)
            except Exception as e:
                print(
                    f"[!] Warning: EVTX read error (possible corruption). Recovered {len(raw_events)} events so far."
                )
                break
    except Exception as e:
        print(f"[-] Error querying event logs: {e}")
        return

    device_memory_cache = {}
    parsed_list = []

    for event in reversed(raw_events):
        try:
            event_xml = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
            root = ET.fromstring(event_xml)
            ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

            time_raw = root.find(".//ns:TimeCreated", ns).attrib.get("SystemTime", "")[
                :19
            ]
            dt = datetime.strptime(time_raw, "%Y-%m-%dT%H:%M:%S")
            event_id = int(root.find(".//ns:EventID", ns).text)
            device_id = root.find('.//ns:Data[@Name="DeviceInstanceId"]', ns).text

            raw_serial = device_id.split("\\")[-1] if "\\" in device_id else device_id
            clean_serial = raw_serial.split("&")[0] if "&" in raw_serial else raw_serial

            if any(x in device_id.upper() for x in ["USB", "HID", "SCSI", "USBSTOR"]):
                # Map Event 410 to Connected and Event 420 to Disconnected
                state = {400: "First Setup", 410: "Connected", 420: "Disconnected"}.get(
                    event_id, "Unknown"
                )

                vid, pid = parse_hardware_ids(device_id)

                if vid:
                    brand, details = interpret_device(device_id)
                    if clean_serial and len(clean_serial) > 4:
                        device_memory_cache[clean_serial.upper()] = (brand, details)
                else:
                    lookup_key = clean_serial.upper()
                    if lookup_key in device_memory_cache:
                        cached_brand, cached_details = device_memory_cache[lookup_key]
                        brand = cached_brand
                        details = f"[Sub-Node] {cached_details}"
                    elif "_??_" in device_id:
                        brand = "Windows Storage Manager"
                        details = "Logical Volume Teardown"
                    else:
                        brand = "Orphaned Hardware Node"
                        details = f"Unresolved ID: {clean_serial[:20]}"

                parsed_list.append(
                    {"datetime": dt, "state": state, "brand": brand, "details": details}
                )
        except Exception:
            continue

    if not parsed_list:
        print("[!] No live hardware interactions identified in this channel.")
        return

    # Deduplication & composite device engine
    merged_timeline = [parsed_list[0]]
    for current in parsed_list[1:]:
        last_merged = merged_timeline[-1]
        time_delta = (current["datetime"] - last_merged["datetime"]).total_seconds()

        # Isolate the base profile by stripping off the serial number bracket
        base_current = current["details"].split(" [S/N:")[0]
        base_last = last_merged["details"].split(" [S/N:")[0]

        same_brand = current["brand"] == last_merged["brand"]
        same_base_device = base_current == base_last

        # If the exact same brand and base hardware trigger events within 2 seconds...
        if time_delta <= 2.0 and same_brand and same_base_device:
            # We only append the new event if it represents a definitive state change (e.g., unplugging)
            if (
                current["state"] == "Disconnected"
                and last_merged["state"] != "Disconnected"
            ):
                merged_timeline.append(current)
            else:
                # It is composite sub-node spam, or a First Setup/Connected overlap. Drop it.
                continue
        else:
            merged_timeline.append(current)

        # Render clean output table
        print(
            f"\n{'Timestamp (UTC)':<22} {'Event State':<15} {'Verified Brand':<28} {'Device Architecture / Profile'}"
        )
        print("=" * 125)
        for item in merged_timeline:
            ts_str = item["datetime"].strftime("%Y-%m-%d %H:%M:%S")
            print(
                f"{ts_str:<22} {item['state']:<15} {item['brand'][:26]:<28} {item['details'][:55]}"
            )

        # NEW: CSV Export Engine
        if output_csv:
            try:
                with open(output_csv, "w", newline="", encoding="utf-8") as csvfile:
                    writer = csv.writer(csvfile)
                    writer.writerow(
                        [
                            "Timestamp (UTC)",
                            "Event State",
                            "Verified Brand",
                            "Device Architecture / Profile",
                        ]
                    )
                    for item in merged_timeline:
                        writer.writerow(
                            [
                                item["datetime"].strftime("%Y-%m-%d %H:%M:%S"),
                                item["state"],
                                item["brand"],
                                item["details"],
                            ]
                        )
                print(f"\n[+] Successfully exported timeline to {output_csv}")
            except Exception as e:
                print(f"\n[-] Failed to write CSV file: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="USB Slurp - Forensic USB timeline generator"
    )
    parser.add_argument(
        "-f",
        "--file",
        type=str,
        help="Path to an offline .evtx file (Microsoft-Windows-Kernel-PnP%%4Configuration.evtx)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        help="Path to save the output as a CSV file (e.g., timeline.csv)",
    )

    args = parser.parse_args()

    # Offline mode (No admin rights required)
    if args.file:
        if not os.path.exists(args.file):
            print(f"[!] Error: Offline file '{args.file}' not found.")
            sys.exit(1)
        process_universal_timeline(offline_file=args.file)

    # Live mode (Requires admin rights to query Windows APIs)
    else:
        if not is_admin():
            print(
                "[-] Administrative elevation required to scan live hardware event registers."
            )
            sys.exit(1)
        process_universal_timeline(offline_file=None)
