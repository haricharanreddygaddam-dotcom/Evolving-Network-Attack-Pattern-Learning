import psutil


def get_network_interfaces():
    interfaces = psutil.net_if_addrs()

    print("\nAvailable Network Interfaces:\n")

    for interface in interfaces:
        print(interface)


if __name__ == "__main__":
    get_network_interfaces()