# visualization.py - FIXED VERSION
import plotly.graph_objects as go
import plotly.express as px
import networkx as nx
import json
from collections import defaultdict, Counter
from datetime import datetime
import numpy as np
from typing import Optional, Dict, List, Tuple


class NetworkVisualizer:
    """
    Advanced Network Traffic Visualization Engine
    Provides interactive, high-performance visualizations for network analysis
    """
    
    def __init__(self, analysis_data: dict):
        self.analysis = analysis_data
        self.color_scheme = {
            'primary': '#667eea',
            'secondary': '#764ba2',
            'success': '#28a745',
            'warning': '#ffc107',
            'danger': '#dc3545',
            'info': '#17a2b8'
        }
    
    def create_network_topology(self) -> Optional[dict]:
        """
        Create enhanced 3D network topology with clustering and metrics
        """
        flows = self.analysis.get("flows", [])
        
        if not flows:
            return None
        
        # Build weighted directed graph
        G = nx.DiGraph()
        edge_data = defaultdict(lambda: {'weight': 0, 'packets': 0, 'flows': 0})
        
        # Limit to top flows by bytes for performance
        sorted_flows = sorted(flows, key=lambda x: x.get('bytes', 0), reverse=True)[:300]
        
        for flow in sorted_flows:
            src = flow.get("src_ip")
            dst = flow.get("dst_ip")
            if src and dst:
                edge_key = (src, dst)
                edge_data[edge_key]['weight'] += flow.get("bytes", 0)
                edge_data[edge_key]['packets'] += flow.get("packets", 0)
                edge_data[edge_key]['flows'] += 1
        
        # Add edges with comprehensive data
        for (src, dst), data in edge_data.items():
            G.add_edge(src, dst, **data)
        
        # Enhanced layout algorithm for better visualization
        try:
            pos = nx.spring_layout(G, k=1.5, iterations=100, seed=42)
        except:
            pos = nx.random_layout(G, seed=42)
        
        # Calculate node metrics
        degree_centrality = nx.degree_centrality(G)
        try:
            betweenness = nx.betweenness_centrality(G)
        except:
            betweenness = {}
        
        # Create edge traces with graduated widths and colors
        edge_traces = []
        max_weight = max([data['weight'] for _, _, data in G.edges(data=True)]) if G.edges() else 1
        
        for edge in G.edges(data=True):
            src, dst, data = edge
            x0, y0 = pos[src]
            x1, y1 = pos[dst]
            
            # Calculate edge width based on data volume
            weight_normalized = data['weight'] / max_weight if max_weight > 0 else 0
            line_width = 0.5 + (weight_normalized * 5)
            
            # Color intensity based on traffic volume
            edge_color = f'rgba(102, 126, 234, {0.3 + weight_normalized * 0.7})'
            
            edge_trace = go.Scatter(
                x=[x0, x1, None],
                y=[y0, y1, None],
                mode='lines',
                line=dict(width=line_width, color=edge_color),
                hovertemplate=(
                    f"<b>Connection</b><br>"
                    f"From: {src}<br>"
                    f"To: {dst}<br>"
                    f"Data: {self._format_bytes(data['weight'])}<br>"
                    f"Packets: {data['packets']:,}<br>"
                    f"Flows: {data['flows']}<br>"
                    "<extra></extra>"
                ),
                showlegend=False
            )
            edge_traces.append(edge_trace)
        
        # Create enhanced node trace with metrics
        node_x = []
        node_y = []
        node_text = []
        node_size = []
        node_color = []
        node_hover = []
        
        for node in G.nodes():
            x, y = pos[node]
            node_x.append(x)
            node_y.append(y)
            
            # Node size based on degree
            degree = G.degree(node)
            size = 15 + (degree * 3)
            node_size.append(min(size, 60))  # Cap maximum size
            
            # Node color based on centrality
            centrality = degree_centrality.get(node, 0)
            node_color.append(centrality)
            
            # Calculate statistics
            in_degree = G.in_degree(node)
            out_degree = G.out_degree(node)
            total_bytes_in = sum([data['weight'] for _, _, data in G.in_edges(node, data=True)])
            total_bytes_out = sum([data['weight'] for _, _, data in G.out_edges(node, data=True)])
            
            # Enhanced hover info
            hover_text = (
                f"<b>IP: {node}</b><br>"
                f"Total Connections: {degree}<br>"
                f"Incoming: {in_degree} | Outgoing: {out_degree}<br>"
                f"Data In: {self._format_bytes(total_bytes_in)}<br>"
                f"Data Out: {self._format_bytes(total_bytes_out)}<br>"
                f"Centrality: {centrality:.3f}<br>"
                f"Betweenness: {betweenness.get(node, 0):.3f}"
            )
            node_hover.append(hover_text)
            
            # Short label for display
            node_text.append(node.split('.')[-1])  # Show last octet only
        
        node_trace = go.Scatter(
            x=node_x,
            y=node_y,
            mode='markers+text',
            hovertemplate='%{hovertext}<extra></extra>',
            hovertext=node_hover,
            text=node_text,
            textposition="top center",
            textfont=dict(size=8, color='white'),
            marker=dict(
                size=node_size,
                color=node_color,
                colorscale='Viridis',
                colorbar=dict(
                    title="Node<br>Centrality",
                    thickness=15,
                    len=0.7,
                    tickfont=dict(size=10)
                ),
                line=dict(width=2, color='white'),
                showscale=True
            ),
            showlegend=False
        )
        
        # Create figure with enhanced layout
        fig = go.Figure(data=edge_traces + [node_trace])
        fig.update_layout(
            title={
                'text': f"Network Topology Map - {len(G.nodes())} Nodes, {len(G.edges())} Connections",
                'x': 0.5,
                'xanchor': 'center',
                'font': {'size': 18, 'color': '#2d3748'}
            },
            showlegend=False,
            hovermode='closest',
            margin=dict(b=20, l=20, r=20, t=60),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            plot_bgcolor='rgba(240, 242, 245, 0.5)',
            paper_bgcolor='white',
            height=700
        )
        
        return json.loads(fig.to_json())
    
    def create_traffic_flow_sankey(self) -> Optional[dict]:
        """
        Enhanced Sankey diagram with better color coding and labels
        """
        flows = self.analysis.get("flows", [])
        
        if not flows:
            return None
        
        # Get top flows by bytes
        top_flows = sorted(flows, key=lambda x: x.get('bytes', 0), reverse=True)[:150]
        
        # Aggregate flows between same src-dst pairs
        flow_aggregation = defaultdict(lambda: {'bytes': 0, 'packets': 0, 'count': 0})
        
        for flow in top_flows:
            src = flow.get("src_ip", "Unknown")
            dst = flow.get("dst_ip", "Unknown")
            key = (src, dst)
            flow_aggregation[key]['bytes'] += flow.get("bytes", 0)
            flow_aggregation[key]['packets'] += flow.get("packets", 0)
            flow_aggregation[key]['count'] += 1
        
        # Build node list (unique IPs)
        nodes = set()
        for src, dst in flow_aggregation.keys():
            nodes.add(src)
            nodes.add(dst)
        
        labels = sorted(list(nodes))
        label_dict = {label: idx for idx, label in enumerate(labels)}
        
        # Build links
        sources = []
        targets = []
        values = []
        link_colors = []
        link_labels = []
        
        for (src, dst), data in flow_aggregation.items():
            sources.append(label_dict[src])
            targets.append(label_dict[dst])
            values.append(data['bytes'])
            
            # Color based on data volume
            if data['bytes'] > 10000000:  # > 10MB
                link_colors.append('rgba(220, 53, 69, 0.4)')  # Red
            elif data['bytes'] > 1000000:  # > 1MB
                link_colors.append('rgba(255, 193, 7, 0.4)')  # Yellow
            else:
                link_colors.append('rgba(102, 126, 234, 0.4)')  # Blue
            
            link_labels.append(
                f"{self._format_bytes(data['bytes'])}<br>"
                f"{data['packets']:,} packets<br>"
                f"{data['count']} flows"
            )
        
        # Create enhanced Sankey
        fig = go.Figure(data=[go.Sankey(
            node=dict(
                pad=20,
                thickness=25,
                line=dict(color="black", width=1),
                label=[self._shorten_ip(ip) for ip in labels],
                color=self.color_scheme['primary'],
                customdata=labels,
                hovertemplate='<b>%{customdata}</b><br>Total flows: %{value}<extra></extra>'
            ),
            link=dict(
                source=sources,
                target=targets,
                value=values,
                color=link_colors,
                customdata=link_labels,
                hovertemplate='<b>Flow Details</b><br>%{customdata}<extra></extra>'
            )
        )])
        
        fig.update_layout(
            title={
                'text': f"Traffic Flow Analysis - Top {len(flow_aggregation)} Connections",
                'x': 0.5,
                'xanchor': 'center',
                'font': {'size': 18}
            },
            font=dict(size=11),
            height=800,
            margin=dict(l=20, r=20, t=60, b=20)
        )
        
        return json.loads(fig.to_json())
    
    def create_geographic_map(self) -> Optional[dict]:
        """
        Enhanced geographic visualization with clustering and metrics
        """
        geo_data = self.analysis.get("geo_data", {})
        threat_intel = self.analysis.get("threat_intelligence", {})
        
        if not geo_data:
            return None
        
        lats = []
        lons = []
        texts = []
        sizes = []
        colors = []
        
        for ip, geo in geo_data.items():
            if geo and geo.get("latitude") and geo.get("longitude"):
                try:
                    lat = float(geo["latitude"])
                    lon = float(geo["longitude"])
                except (ValueError, TypeError):
                    continue
                
                lats.append(lat)
                lons.append(lon)
                
                # Get threat intelligence
                threat = threat_intel.get(ip, {})
                is_malicious = threat.get('is_malicious', 0)
                reputation = threat.get('reputation_score', 0)
                
                # Build comprehensive hover text
                city = geo.get('city', 'Unknown')
                country = geo.get('country_name', 'Unknown')
                isp = geo.get('isp', 'Unknown')
                
                threat_status = "⚠️ MALICIOUS" if is_malicious else "✅ Clean"
                
                hover_text = (
                    f"<b>{ip}</b><br>"
                    f"Location: {city}, {country}<br>"
                    f"ISP: {isp}<br>"
                    f"Status: {threat_status}<br>"
                    f"Reputation: {reputation}/100"
                )
                texts.append(hover_text)
                
                # Size based on traffic (if available)
                sizes.append(15 if not is_malicious else 25)
                
                # Color based on threat level
                if is_malicious:
                    colors.append(self.color_scheme['danger'])
                elif reputation < 50:
                    colors.append(self.color_scheme['warning'])
                else:
                    colors.append(self.color_scheme['primary'])
        
        if not lats:
            return None
        
        fig = go.Figure(data=go.Scattergeo(
            lon=lons,
            lat=lats,
            text=texts,
            mode='markers',
            marker=dict(
                size=sizes,
                color=colors,
                line=dict(width=1, color='white'),
                opacity=0.8,
                symbol='circle'
            ),
            hovertemplate='%{text}<extra></extra>'
        ))
        
        fig.update_layout(
            title={
                'text': f"Geographic Distribution - {len(lats)} Locations",
                'x': 0.5,
                'xanchor': 'center',
                'font': {'size': 18}
            },
            geo=dict(
                projection_type='natural earth',
                showland=True,
                landcolor='rgb(243, 243, 243)',
                coastlinecolor='rgb(204, 204, 204)',
                showcountries=True,
                countrycolor='rgb(204, 204, 204)',
                showocean=True,
                oceancolor='rgb(230, 245, 255)'
            ),
            height=600,
            margin=dict(l=0, r=0, t=60, b=0)
        )
        
        return json.loads(fig.to_json())
    
    def create_protocol_pie_chart(self) -> Optional[dict]:
        """
        Enhanced protocol distribution with better colors and details
        """
        protocols = self.analysis.get("protocols", [])
        
        if not protocols:
            return None
        
        # Limit to top protocols
        top_protocols = protocols[:15]
        
        labels = [p[0] for p in top_protocols]
        values = [p[1] for p in top_protocols]
        
        # Calculate total
        total = sum(values)
        
        # Custom colors for common protocols
        protocol_colors = {
            'TCP': '#667eea',
            'UDP': '#764ba2',
            'HTTP': '#28a745',
            'HTTPS': '#17a2b8',
            'DNS': '#ffc107',
            'TLS': '#6f42c1',
            'ICMP': '#fd7e14'
        }
        
        colors = [protocol_colors.get(p, px.colors.sequential.Purples[i % 9]) 
                  for i, p in enumerate(labels)]
        
        # Create enhanced pie chart
        fig = go.Figure(data=[go.Pie(
            labels=labels,
            values=values,
            hole=0.4,
            marker=dict(colors=colors, line=dict(color='white', width=2)),
            textinfo='label+percent',
            textposition='outside',
            textfont=dict(size=12),
            hovertemplate=(
                "<b>%{label}</b><br>"
                "Packets: %{value:,}<br>"
                "Percentage: %{percent}<br>"
                "<extra></extra>"
            )
        )])
        
        fig.update_layout(
            title={
                'text': f"Protocol Distribution - {len(protocols)} Total Protocols",
                'x': 0.5,
                'xanchor': 'center',
                'font': {'size': 18}
            },
            annotations=[dict(
                text=f'{total:,}<br>Total<br>Packets',
                x=0.5, y=0.5,
                font_size=14,
                showarrow=False
            )],
            height=600,
            showlegend=True,
            legend=dict(
                orientation="v",
                yanchor="middle",
                y=0.5,
                xanchor="left",
                x=1.1
            )
        )
        
        return json.loads(fig.to_json())
    
    def create_timeline_chart(self) -> Optional[dict]:
        """
        Enhanced timeline with multiple metrics and better visualization
        """
        flows = self.analysis.get("flows", [])
        
        if not flows:
            return None
        
        # Parse timestamps and aggregate by time bucket
        time_data = defaultdict(lambda: {'bytes': 0, 'packets': 0, 'flows': 0})
        
        for flow in flows:
            start_time = flow.get("start_time")
            if start_time:
                # Convert to datetime if string
                if isinstance(start_time, str):
                    try:
                        start_time = datetime.fromisoformat(start_time.replace('Z', '+00:00'))
                    except:
                        continue
                elif not isinstance(start_time, datetime):
                    continue
                
                # Round to nearest 10 seconds for smoother visualization
                bucket = start_time.replace(second=(start_time.second // 10) * 10, microsecond=0)
                
                time_data[bucket]['bytes'] += flow.get("bytes", 0)
                time_data[bucket]['packets'] += flow.get("packets", 0)
                time_data[bucket]['flows'] += 1
        
        if not time_data:
            return None
        
        # Sort by time
        sorted_times = sorted(time_data.keys())
        bytes_vals = [time_data[t]['bytes'] for t in sorted_times]
        packets_vals = [time_data[t]['packets'] for t in sorted_times]
        flows_vals = [time_data[t]['flows'] for t in sorted_times]
        
        # Create multi-trace timeline
        fig = go.Figure()
        
        # Bytes trace (primary y-axis)
        fig.add_trace(go.Scatter(
            x=sorted_times,
            y=bytes_vals,
            name='Data Volume',
            mode='lines',
            line=dict(color=self.color_scheme['primary'], width=3),
            fill='tozeroy',
            fillcolor=f'rgba(102, 126, 234, 0.2)',
            hovertemplate='<b>Data Volume</b><br>Time: %{x}<br>Bytes: %{y:,.0f}<extra></extra>',
            yaxis='y1'
        ))
        
        # Packets trace (secondary y-axis)
        fig.add_trace(go.Scatter(
            x=sorted_times,
            y=packets_vals,
            name='Packet Count',
            mode='lines',
            line=dict(color=self.color_scheme['warning'], width=2, dash='dash'),
            hovertemplate='<b>Packets</b><br>Time: %{x}<br>Count: %{y:,.0f}<extra></extra>',
            yaxis='y2'
        ))
        
        fig.update_layout(
            title={
                'text': "Network Activity Timeline - Traffic Over Time",
                'x': 0.5,
                'xanchor': 'center',
                'font': {'size': 18}
            },
            xaxis=dict(
                title="Time",
                showgrid=True,
                gridcolor='rgba(200, 200, 200, 0.3)'
            ),
            yaxis=dict(
                title="Bytes Transferred",
                titlefont=dict(color=self.color_scheme['primary']),
                tickfont=dict(color=self.color_scheme['primary']),
                showgrid=True,
                gridcolor='rgba(200, 200, 200, 0.2)'
            ),
            yaxis2=dict(
                title="Packet Count",
                titlefont=dict(color=self.color_scheme['warning']),
                tickfont=dict(color=self.color_scheme['warning']),
                overlaying='y',
                side='right'
            ),
            hovermode='x unified',
            height=500,
            legend=dict(
                x=0.02,
                y=0.98,
                bgcolor='rgba(255, 255, 255, 0.8)',
                bordercolor='rgba(0, 0, 0, 0.2)',
                borderwidth=1
            ),
            plot_bgcolor='white',
            paper_bgcolor='white'
        )
        
        return json.loads(fig.to_json())
    
    def create_port_analysis_chart(self) -> Optional[dict]:
        """
        NEW: Port usage analysis with service identification
        """
        flows = self.analysis.get("flows", [])
        
        if not flows:
            return None
        
        port_data = defaultdict(lambda: {'bytes': 0, 'connections': 0, 'service': 'Unknown'})
        
        for flow in flows:
            port = flow.get("dst_port")
            service = flow.get("dst_service", "Unknown")
            if port:
                port_data[port]['bytes'] += flow.get("bytes", 0)
                port_data[port]['connections'] += 1
                port_data[port]['service'] = service
        
        # Get top ports
        top_ports = sorted(port_data.items(), key=lambda x: x[1]['bytes'], reverse=True)[:20]
        
        ports = [str(p[0]) for p in top_ports]
        services = [p[1]['service'] for p in top_ports]
        bytes_vals = [p[1]['bytes'] for p in top_ports]
        connections = [p[1]['connections'] for p in top_ports]
        
        fig = go.Figure()
        
        # FIXED: Removed duplicate hovertemplate
        fig.add_trace(go.Bar(
            x=ports,
            y=bytes_vals,
            name='Data Volume',
            marker_color=self.color_scheme['primary'],
            text=[self._format_bytes(b) for b in bytes_vals],
            textposition='outside',
            customdata=list(zip(services, connections)),
            hovertemplate=(
                "<b>Port %{x}</b><br>"
                "Service: %{customdata[0]}<br>"
                "Data: %{y:,.0f} bytes<br>"
                "Connections: %{customdata[1]:,}<br>"
                "<extra></extra>"
            )
        ))
        
        fig.update_layout(
            title={
                'text': "Top 20 Ports by Data Volume",
                'x': 0.5,
                'xanchor': 'center',
                'font': {'size': 18}
            },
            xaxis_title="Port Number",
            yaxis_title="Bytes Transferred",
            height=500,
            showlegend=False,
            plot_bgcolor='white',
            paper_bgcolor='white'
        )
        
        return json.loads(fig.to_json())
    
    # Helper methods
    def _format_bytes(self, bytes_val: int) -> str:
        """Format bytes to human-readable format"""
        if bytes_val == 0:
            return "0 B"
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_val < 1024.0:
                return f"{bytes_val:.2f} {unit}"
            bytes_val /= 1024.0
        return f"{bytes_val:.2f} PB"
    
    def _shorten_ip(self, ip: str) -> str:
        """Shorten IP address for display"""
        parts = ip.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}...{parts[3]}"
        return ip
