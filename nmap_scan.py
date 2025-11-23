import nmap

# Create Nmap PortScanner object
scanner = nmap.PortScanner()

# Ask user for target IP
ip = input("Enter target IP: ")

# ----- PORT SCAN -----
# Scan UDP ports 10–200 on the target
scanner.scan(ip, '10-200', arguments='-sU')

print(f"\nResults for {ip}")
for proto in scanner[ip].all_protocols():
    ports = scanner[ip][proto].keys()
    for port in ports:
        state = scanner[ip][proto][port]['state']
        print(f"Port {port}/{proto}: {state}")

# ----- OS DETECTION -----
# Try to detect operating system on the target
scanner.scan(ip, arguments='-O')

if ip in scanner.all_hosts() and 'osmatch' in scanner[ip]:
    for match in scanner[ip]['osmatch']:
        print(f"Detected OS: {match['name']} ({match['accuracy']}% accuracy)")
else:
    print("Could not detect the OS.")

# ----- HOST DATE/TIME INFO -----
# Run host-time NSE script to get host date/time info
scanner.scan(ip, arguments='--script host-time')

if ip not in scanner.all_hosts():
    print("Host did not respond to host-time scan.")
else:
    if 'hostscript' in scanner[ip]:
        found_host_time = False
        for script in scanner[ip]['hostscript']:
            if script.get('id') == 'host-time':
                print("\nHost Time Information:")
                print(script.get('output', 'No output from host-time script.'))
                found_host_time = True
        if not found_host_time:
            print("No host-time information available.")
    else:
        print("No host-time information available.")

# ----- SNMP NSE SCRIPTS -----
print("\nRunning SNMP NSE Scripts...")
scanner.scan(ip, arguments='-sU -p 161 --script "snmp*"')

# SNMP NSE output is attached to UDP port 161 as 'script'
if (
    ip in scanner.all_hosts()
    and 'udp' in scanner[ip]
    and 161 in scanner[ip]['udp']
    and 'script' in scanner[ip]['udp'][161]
):
    print("\nSNMP script output for UDP/161:")
    for script_id, output in scanner[ip]['udp'][161]['script'].items():
        print(f"\n[{script_id}]")
        print(output)
else:
    print("No SNMP script output found for UDP/161 (or scripts returned no data).")

input("\nScan finished. Press ENTER to exit...")
