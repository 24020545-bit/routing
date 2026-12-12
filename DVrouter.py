####################################################
# DVrouter.py
# Name:
# HUID:
#####################################################

import json
from packet import Packet
from router import Router


class DVrouter(Router):
    """Distance vector routing protocol implementation.

    Add your own class fields and initialization code (e.g. to create forwarding table
    data structures). See the `Router` base class for docstrings of the methods to
    override.
    """

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.prev_tick = 0

        # Maximum distance
        self.max_dist = 16

        # Neighbor information: port -> endpoint and cost
        self.adj_links = {}

        # Distance vectors received from neighbors
        self.peer_dvs = {}

        # Own distance vector
        self.local_dv = {self.addr: 0}

        # Forwarding table: destination -> port
        self.route_map = {}

    def handle_packet(self, port, packet):
        """Process incoming packet."""

        if packet.is_traceroute:

            # Forward normal data packet
            if packet.dst_addr == self.addr:
                return

            if packet.dst_addr in self.route_map:
                egress_port = self.route_map[packet.dst_addr]
                self.send(egress_port, packet)

        elif packet.is_routing:

            # Ignore packets from unknown links
            if port not in self.adj_links:
                return

            try:
                incoming_dv = json.loads(packet.content)
            except (ValueError, TypeError):
                return

            if not isinstance(incoming_dv, dict):
                return

            parsed_dv = {}

            for target_node, metric in incoming_dv.items():
                try:
                    metric = float(metric)

                    if 0 <= metric < self.max_dist:
                        parsed_dv[target_node] = metric
                    else:
                        parsed_dv[target_node] = self.max_dist

                except (ValueError, TypeError):
                    continue

            # Update neighbor vector if changed
            if self.peer_dvs.get(port) != parsed_dv:

                self.peer_dvs[port] = parsed_dv

                # Recalculate routing information
                self._recompute_routes()

                # Broadcast updated distance vector
                self._send_dv_updates()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""

        # Save neighbor information
        self.adj_links[port] = {
            "endpoint": endpoint,
            "cost": cost
        }

        # Initialize neighbor distance vector
        self.peer_dvs[port] = {
            endpoint: 0
        }

        # Update routing table
        self._recompute_routes()

        # Broadcast distance vector
        self._send_dv_updates()

    def handle_remove_link(self, port):
        """Handle removed link."""

        # Remove neighbor information
        if port in self.adj_links:
            del self.adj_links[port]

        if port in self.peer_dvs:
            del self.peer_dvs[port]

        # Recalculate routing table
        self._recompute_routes()

        # Broadcast updated distance vector
        self._send_dv_updates()

    def handle_time(self, time_ms):
        """Handle current time."""

        if time_ms - self.prev_tick >= self.heartbeat_time:
            self.prev_tick = time_ms

            # Periodic broadcast
            self._send_dv_updates()

    def _recompute_routes(self):
        """Recalculate distance vector and forwarding table."""

        # Collect all known destinations
        known_nodes = {self.addr}

        for link_port, link_info in self.adj_links.items():

            known_nodes.add(link_info["endpoint"])

            if link_port in self.peer_dvs:
                known_nodes.update(
                    self.peer_dvs[link_port].keys()
                )

        # Initialize new tables
        updated_dv = {
            self.addr: 0
        }

        updated_map = {}

        # Calculate shortest path to each destination
        for target_node in known_nodes:

            if target_node == self.addr:
                continue

            min_metric = self.max_dist
            chosen_port = None

            for link_port, link_info in self.adj_links.items():

                edge_weight = link_info["cost"]
                peer_addr = link_info["endpoint"]

                # Directly connected destination
                if target_node == peer_addr:
                    total_metric = edge_weight

                else:
                    peer_table = self.peer_dvs.get(
                        link_port, {}
                    )

                    reported_metric = peer_table.get(
                        target_node, self.max_dist
                    )

                    total_metric = edge_weight + reported_metric

                # Select lowest-cost path
                if (
                    total_metric < min_metric
                    and total_metric < self.max_dist
                ):
                    min_metric = total_metric
                    chosen_port = link_port

            updated_dv[target_node] = min_metric

            if chosen_port is not None:
                updated_map[target_node] = chosen_port

        # Update local routing information
        self.local_dv = updated_dv
        self.route_map = updated_map

    def _send_dv_updates(self):
        """Broadcast distance vector to all neighbors."""

        for link_port, link_info in self.adj_links.items():

            # Create a copy of the current distance vector
            outbound_dv = dict(self.local_dv)

            # Poisoned Reverse
            for target_node, hop_port in self.route_map.items():

                if hop_port == link_port:
                    outbound_dv[target_node] = self.max_dist

            # Create routing packet
            update_pkt = Packet(
                Packet.ROUTING,
                self.addr,
                link_info["endpoint"],
                json.dumps(outbound_dv)
            )

            # Send routing packet
            self.send(link_port, update_pkt)

    def __repr__(self):
        """Representation for debugging in the network visualizer."""

        return (
            f"DVrouter(addr={self.addr}, "
            f"distance_vector={self.local_dv}, "
            f"forwarding_table={self.route_map})"
        )