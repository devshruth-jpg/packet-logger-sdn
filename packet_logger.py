from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, udp, icmp
from ryu.lib.packet import ether_types
import datetime
import csv
import os

LOG_FILE = "logs/packet_log.csv"

class PacketLogger(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PacketLogger, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.packet_count = 0

        # Create logs directory and CSV file
        os.makedirs("logs", exist_ok=True)
        with open(LOG_FILE, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "No", "Timestamp", "Switch DPID", "In Port",
                "Src MAC", "Dst MAC", "EtherType",
                "Protocol", "Src IP", "Dst IP",
                "Src Port", "Dst Port", "Extra Info"
            ])
        self.logger.info("=== Packet Logger SDN Controller Started ===")
        self.logger.info("Logging to: %s", LOG_FILE)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Install table-miss flow entry so ALL packets come to controller."""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Table-miss: send all unmatched packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(
            ofproto.OFPP_CONTROLLER,
            ofproto.OFPCML_NO_BUFFER
        )]
        self.add_flow(datapath, priority=0, match=match, actions=actions)
        self.logger.info("Switch %s connected", datapath.id)

    def add_flow(self, datapath, priority, match, actions, idle=0, hard=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions
        )]
        mod = parser.OFPFlowMod(
            datapath=datapath, priority=priority,
            idle_timeout=idle, hard_timeout=hard,
            match=match, instructions=inst
        )
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        dpid = datapath.id

        # Parse the packet
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        # Skip LLDP (topology discovery noise)
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        # --- Extract Layer 2 info ---
        src_mac = eth.src
        dst_mac = eth.dst
        ethertype = hex(eth.ethertype)

        # --- Extract Layer 3/4 info ---
        protocol = "UNKNOWN"
        src_ip = dst_ip = src_port = dst_port = extra = "-"

        arp_pkt  = pkt.get_protocol(arp.arp)
        ip_pkt   = pkt.get_protocol(ipv4.ipv4)
        icmp_pkt = pkt.get_protocol(icmp.icmp)
        tcp_pkt  = pkt.get_protocol(tcp.tcp)
        udp_pkt  = pkt.get_protocol(udp.udp)

        if arp_pkt:
            protocol = "ARP"
            src_ip   = arp_pkt.src_ip
            dst_ip   = arp_pkt.dst_ip
            extra    = "Request" if arp_pkt.opcode == arp.ARP_REQUEST else "Reply"

        elif ip_pkt:
            src_ip = ip_pkt.src
            dst_ip = ip_pkt.dst

            if icmp_pkt:
                protocol = "ICMP"
                extra = "type=%d code=%d" % (icmp_pkt.type, icmp_pkt.code)

            elif tcp_pkt:
                protocol = "TCP"
                src_port = str(tcp_pkt.src_port)
                dst_port = str(tcp_pkt.dst_port)
                flags = []
                if tcp_pkt.bits & 0x02: flags.append("SYN")
                if tcp_pkt.bits & 0x10: flags.append("ACK")
                if tcp_pkt.bits & 0x01: flags.append("FIN")
                if tcp_pkt.bits & 0x04: flags.append("RST")
                extra = "flags=[%s]" % ",".join(flags) if flags else "-"

            elif udp_pkt:
                protocol = "UDP"
                src_port = str(udp_pkt.src_port)
                dst_port = str(udp_pkt.dst_port)

            else:
                protocol = "IPv4(proto=%d)" % ip_pkt.proto

        else:
            protocol = "ETH(type=%s)" % ethertype

        # --- Log to file and console ---
        self.packet_count += 1
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")

        with open(LOG_FILE, "a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                self.packet_count, timestamp, dpid, in_port,
                src_mac, dst_mac, ethertype,
                protocol, src_ip, dst_ip,
                src_port, dst_port, extra
            ])

        self.logger.info(
            "[#%04d] %s | SW:%s Port:%s | %s->%s | Proto:%-5s | %s->%s | Ports:%s->%s | %s",
            self.packet_count, timestamp, dpid, in_port,
            src_mac, dst_mac, protocol,
            src_ip, dst_ip, src_port, dst_port, extra
        )

        # --- Learning switch forwarding (so network still works!) ---
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port

        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
            # Install a flow rule for known destinations
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst_mac)
            actions = [parser.OFPActionOutput(out_port)]
            self.add_flow(datapath, priority=1, match=match,
                          actions=actions, idle=10)
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        )
        datapath.send_msg(out)
