import nmap

#1. Initialize the nmap scanner object for script to use
scanner = nmap.PortScanner()

while True:

    #2. Define target using IP set for target machine
    target = input("Enter the target IP (ex. 10.0.0.2): ")
    #3 set range of ports to be scanned
    range = input("Enter the port range (ex. 21-443): ")
    #4 get extra arguments if wanted
    args = input("Enter extra arguments if wanted (ex. -A) [Defaults to normal scan]: ")
    
    try:
        #3. Start scan using .scan(target, ports, arguments)
        # numbers 21-443 scans the most common service ports like FTP, SSH, HTTP, HTTPS
        # (TCP handshake checks for connection, then finds out the service and version running)
        print(f"starting scan on {target}")
        results = scanner.scan(target, range, args)

        if target not in results['scan']:
            print("Scan unsuccessful, try again\n")
            continue

        #break out of validation loop if no errors
        break
    except nmap.PortScannerError as e:
        print(f"\nScan Failed: {e}\n")
        print("Input likely invalid\n\n")
        continue
    except Exception as e:
        print(f"\nUnexpected Error: {e}\n\n")
        continue


#scan gives results in a dictionary that has to be traversed
if target in results['scan']:
    #check if any ports were found
    if 'tcp' in results['scan'][target]:
        #sort ports to print in order
        found_ports = results['scan'][target]['tcp']
        
        #set header of table/columns for the output
        print(f"\n{'Port':<10} {'State':<15} {'Service':<10} {'Version'}")
        #retrieve different info depending on arguments
        #empty/unknown if not applicable
        for port, info in found_ports.items():
            service = info.get('name') or 'n/a'
            product = info.get('product') or ''
            version = info.get('version') or ''
            if not service:
                service = "unknown"

            stateSolo = info.get('state', 'n/a')
            reason = info.get('reason', 'n/a')
            state = f"{stateSolo}({reason})" #will look like "open(syn-ack)"

            #combine product w/ version for last column of output
            fullVersion = f"{product} {version}".strip() or "n/a"

            print(f"{port:<10} {state:<15} {service:<10} {fullVersion}")


            #extra data
            #1 OS detection (-O)
            if 'osmatch' in results['scan'][target] and results['scan'][target]['osmatch']:
                print(f"   *** Device Detection (OS):")
                for os in results['scan'][target]['osmatch']:
                    print(f"      * {os['name']} - Accuracy: {os['accuracy']}%")

            #2 Host Script results (-sC)
            if 'hostscript' in results['scan'][target]:
                print(f"   === Host Scripts:")
                for script in results['scan'][target]['hostscript']:
                    print(f"      *** {script['id']}: {script['output'].strip()}")

            #3 Port Script results (-sC)
            for port, info in found_ports.items():
                if 'script' in info:
                    print(f"   [-] Extra Data for Port {port}:")
                    for script_id, script_out in info['script'].items():
                        print(f"      - {script_id}: {script_out.strip()}")

            print("-"*50)
    
    else:
        print(f'No TCP ports were found open.')
else:
    print(f"Scan is unsuccessful")