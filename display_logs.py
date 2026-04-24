import csv
import sys
from collections import Counter

LOG_FILE = "logs/packet_log.csv"

def display_logs(filter_proto=None):
    print("\n" + "="*90)
    print("PACKET LOG VIEWER — SDN Controller")
    print("="*90)

    rows = []
    proto_counter = Counter()

    with open(LOG_FILE, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
            proto_counter[row["Protocol"]] += 1

    # Filter if requested
    if filter_proto:
        rows = [r for r in rows if r["Protocol"].upper() == filter_proto.upper()]

    # Display
    print(f"{'No':<5} {'Time':<26} {'SW':<4} {'Port':<5} "
          f"{'Protocol':<8} {'Src IP':<14} {'Dst IP':<14} "
          f"{'Src Port':<10} {'Dst Port':<10} {'Info'}")
    print("-"*110)

    for r in rows:
        print(f"{r['No']:<5} {r['Timestamp']:<26} {r['Switch DPID']:<4} "
              f"{r['In Port']:<5} {r['Protocol']:<8} {r['Src IP']:<14} "
              f"{r['Dst IP']:<14} {r['Src Port']:<10} {r['Dst Port']:<10} "
              f"{r['Extra Info']}")

    print("\n" + "="*50)
    print("PROTOCOL SUMMARY")
    print("="*50)
    for proto, count in proto_counter.most_common():
        bar = "█" * count
        print(f"  {proto:<12} {count:>4}  {bar}")
    print(f"\n  TOTAL PACKETS LOGGED: {len(rows)}")

if __name__ == "__main__":
    proto = sys.argv[1] if len(sys.argv) > 1 else None
    display_logs(proto)
