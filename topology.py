from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink

def create_topology():
    net = Mininet(controller=RemoteController,
                  switch=OVSSwitch,
                  link=TCLink)

    # Remote Ryu controller
    c0 = net.addController('c0',
                            controller=RemoteController,
                            ip='127.0.0.1',
                            port=6633)

    # Switches
    s1 = net.addSwitch('s1')
    s2 = net.addSwitch('s2')

    # Hosts
    h1 = net.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
    h2 = net.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
    h3 = net.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
    h4 = net.addHost('h4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')

    # Links: hosts to switches
    net.addLink(h1, s1, bw=10)
    net.addLink(h2, s1, bw=10)
    net.addLink(h3, s2, bw=10)
    net.addLink(h4, s2, bw=10)

    # Switch-to-switch link
    net.addLink(s1, s2, bw=100)

    net.start()
    print("\n=== Topology Started ===")
    print("Hosts: h1(10.0.0.1), h2(10.0.0.2), h3(10.0.0.3), h4(10.0.0.4)")
    print("Switches: s1 <--> s2")
    print("Controller: Ryu @ 127.0.0.1:6633")
    print("\nTry these test commands in the CLI:")
    print("  h1 ping h2          # ICMP logging")
    print("  h1 ping h3          # Cross-switch ICMP")
    print("  h1 iperf h4         # TCP/UDP logging")
    print("  h2 ping h4          # ARP + ICMP")
    print("=============================\n")

    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_topology()
