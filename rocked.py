#!/usr/bin/env python3
"""
ROCKED - Reconnaissance & Offensive Cybersecurity Kit for Enumeration & Detection
A penetration testing assistant for web application security assessment.
Built for educational purposes and authorized security testing only.
"""

import customtkinter as ctk
from PIL import Image, ImageTk
import threading
import math
import time
import random
from modules.sqli_detector import SQLiDetector
from modules.web_fingerprint import WebFingerprinter
from modules.vuln_lookup import VulnLookup
from modules.enumerator import Enumerator
from utils.helpers import validate_url, sanitize_output
import tkinter as tk
from tkinter import scrolledtext
import queue
import webbrowser

# Set appearance
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class Rocket3D:
    """3D Rocket model with wireframe rotation - Falcon 9 style."""

    def __init__(self):
        self.vertices = []
        self.edges = []
        self.particles = []
        self.angle_y = 0
        self.angle_x = 15
        self.generate_rocket_mesh()
        self.generate_particles()

    def generate_rocket_mesh(self):
        """Generate detailed 3D Falcon 9 rocket vertices."""
        self.vertices = []
        self.edges = []

        body_radius = 12
        body_height = 100
        nose_height = 35
        segments = 12

        # Body cylinder
        for i in range(segments):
            angle = (2 * math.pi * i) / segments
            x = body_radius * math.cos(angle)
            z = body_radius * math.sin(angle)
            self.vertices.append([x, body_height / 2, z])
            self.vertices.append([x, -body_height / 2, z])

        # Nose cone rings
        for j in range(1, 6):
            progress = j / 6
            r = body_radius * (1 - progress * 0.85)
            y = -body_height / 2 - (nose_height * progress)
            for i in range(segments):
                angle = (2 * math.pi * i) / segments
                self.vertices.append([r * math.cos(angle), y, r * math.sin(angle)])

        # Nose tip
        self.vertices.append([0, -body_height / 2 - nose_height, 0])

        # Body edges
        for i in range(segments):
            ni = (i + 1) % segments
            self.edges.append((i * 2, i * 2 + 1))
            self.edges.append((i * 2, ni * 2))
            self.edges.append((i * 2 + 1, ni * 2 + 1))

        # Nose edges
        base = segments * 2
        for j in range(5):
            for i in range(segments):
                ni = (i + 1) % segments
                idx = base + j * segments + i
                self.edges.append((idx, idx + 1 if (i + 1) < segments else base + j * segments))
                if j < 4:
                    self.edges.append((idx, idx + segments))

        # Connect to tip
        tip_idx = len(self.vertices) - 1
        last_ring = base + 4 * segments
        for i in range(segments):
            if last_ring + i < tip_idx:
                self.edges.append((last_ring + i, tip_idx))

        # Grid fins (4)
        for f in range(4):
            fa = (math.pi / 2) * f
            bx, bz = body_radius * math.cos(fa), body_radius * math.sin(fa)
            ox, oz = (body_radius + 18) * math.cos(fa), (body_radius + 18) * math.sin(fa)
            v = len(self.vertices)
            self.vertices.extend([
                [bx, body_height / 2 - 8, bz],
                [bx, body_height / 2 + 12, bz],
                [ox, body_height / 2 + 18, oz]
            ])
            self.edges.extend([(v, v + 1), (v + 1, v + 2), (v + 2, v)])

        # Landing legs (4)
        for l in range(4):
            la = (math.pi / 2) * l + (math.pi / 4)
            lx, lz = body_radius * math.cos(la), body_radius * math.sin(la)
            ex, ez = (body_radius + 22) * math.cos(la), (body_radius + 22) * math.sin(la)
            v = len(self.vertices)
            self.vertices.extend([[lx, body_height / 2 - 5, lz], [ex, body_height / 2 + 25, ez]])
            self.edges.append((v, v + 1))

        # SpaceX stripe
        for i in range(0, segments, 2):
            a1 = (2 * math.pi * i) / segments
            a2 = (2 * math.pi * (i + 1)) / segments
            v = len(self.vertices)
            self.vertices.extend([
                [body_radius * 1.02 * math.cos(a1), -body_height / 4, body_radius * 1.02 * math.sin(a1)],
                [body_radius * 1.02 * math.cos(a2), -body_height / 4, body_radius * 1.02 * math.sin(a2)]
            ])
            self.edges.append((v, v + 1))

    def generate_particles(self):
        """Generate exhaust particles."""
        self.particles = []
        for _ in range(60):
            a = random.uniform(0, 2 * math.pi)
            s = random.uniform(0, 12)
            y_off = random.uniform(0, 50)
            self.particles.append({
                'x': s * math.cos(a), 'y': 50 + y_off + s * 0.4, 'z': s * math.sin(a),
                'speed': random.uniform(1.5, 4), 'life': random.uniform(0, 1),
                'size': random.uniform(1.5, 4)
            })

    def rotate_point(self, p):
        """Rotate point around Y then X axis."""
        x, y, z = p
        cy, sy = math.cos(self.angle_y), math.sin(self.angle_y)
        xr, zr = x * cy - z * sy, x * sy + z * cy
        cx, sx = math.cos(math.radians(self.angle_x)), math.sin(math.radians(self.angle_x))
        yr, zf = y * cx - zr * sx, y * sx + zr * cx
        return xr, yr, zf

    def project(self, p, cx, cy, scale=2.2, dist=280):
        """3D to 2D perspective projection."""
        x, y, z = p
        f = dist / (dist + z)
        return int(cx + x * scale * f), int(cy + y * scale * f), z

    def update(self):
        """Update rotation and particles."""
        self.angle_y += 0.025
        for p in self.particles:
            p['y'] += p['speed']
            p['life'] -= 0.025
            if p['life'] <= 0 or p['y'] > 120:
                a = random.uniform(0, 2 * math.pi)
                s = random.uniform(0, 8)
                p['x'], p['z'] = s * math.cos(a), s * math.sin(a)
                p['y'] = 50 + s * 0.3
                p['life'] = 1.0


class RocketCanvas(ctk.CTkCanvas):
    """3D Wireframe rotating rocket display."""

    def __init__(self, master, **kwargs):
        super().__init__(master, bg='#0a0a15', highlightthickness=0, **kwargs)
        self.rocket = Rocket3D()
        self.stars = self._gen_stars(180)
        self.scan_line = 0
        self.animating = True
        self._draw_frame()

    def _gen_stars(self, n):
        """Generate starfield."""
        return [(random.randint(0, 600), random.randint(0, 450),
                 random.uniform(0.5, 2.5), random.uniform(0.3, 1.0),
                 random.uniform(0, 6.28)) for _ in range(n)]

    def _draw_frame(self):
        """Render one frame."""
        if not self.animating:
            return

        self.delete("all")
        w = self.winfo_width() or 600
        h = self.winfo_height() or 450
        cx, cy = w // 2, h // 2

        # Starfield
        t = time.time()
        for x, y, sz, br, ph in self.stars:
            tw = br * (0.6 + 0.4 * math.sin(t * 1.5 + ph))
            c = f'#{int(200*tw):02x}{int(220*tw):02x}{int(255*tw):02x}'
            self.create_oval(x - sz, y - sz, x + sz, y + sz, fill=c, outline='')

        # Scan lines effect
        self.scan_line = (self.scan_line + 3) % h
        for i in range(0, h, 4):
            alpha = 0.03 if (i // 4) % 2 == 0 else 0.01
            c = f'#{int(255*alpha):02x}{int(255*alpha):02x}{int(255*alpha):02x}'
            self.create_line(0, i, w, i, fill=c)

        # Glowing scan line
        self.create_line(0, self.scan_line, w, self.scan_line, fill='#00ff8833', width=2)

        # Update and render rocket
        self.rocket.update()

        # Get projected data
        proj_verts = [self.rocket.project(self.rocket.rotate_point(v), cx, cy) for v in self.rocket.vertices]

        # Draw edges sorted by depth
        edges_depth = []
        for e in self.rocket.edges:
            if e[0] < len(proj_verts) and e[1] < len(proj_verts):
                p1, p2 = proj_verts[e[0]], proj_verts[e[1]]
                edges_depth.append((p1, p2, (p1[2] + p2[2]) / 2))
        edges_depth.sort(key=lambda x: x[2], reverse=True)

        # Draw wireframe
        for p1, p2, z in edges_depth:
            # Color based on depth - cyan/green glow
            depth_factor = max(0.3, min(1.0, 1 - (z + 50) / 150))
            r = int(0 * depth_factor)
            g = int(255 * depth_factor)
            b = int(136 * depth_factor)
            color = f'#{r:02x}{g:02x}{b:02x}'
            self.create_line(p1[0], p1[1], p2[0], p2[1], fill=color, width=1)

        # Draw vertices as glowing points
        for px, py, z in proj_verts:
            depth_factor = max(0.4, min(1.0, 1 - (z + 50) / 150))
            size = 2 * depth_factor
            g = int(255 * depth_factor)
            b = int(180 * depth_factor)
            color = f'#00{g:02x}{b:02x}'
            self.create_oval(px - size, py - size, px + size, py + size, fill=color, outline='')

        # Draw exhaust particles
        for p in self.rocket.particles:
            rotated = self.rocket.rotate_point([p['x'], p['y'], p['z']])
            px, py, _ = self.rocket.project(rotated, cx, cy)
            sz = p['size'] * p['life']
            life = p['life']
            # Orange to yellow gradient
            r = int(255 * life)
            g = int(150 + 100 * (1 - life))
            b = int(50 * (1 - life))
            color = f'#{r:02x}{g:02x}{b:02x}'
            self.create_oval(px - sz, py - sz, px + sz, py + sz, fill=color, outline='')

        # Title with glow effect
        # Glow
        for offset in [3, 2, 1]:
            alpha = 0.1 * (4 - offset)
            glow_color = f'#{int(0):02x}{int(255*alpha):02x}{int(136*alpha):02x}'
            self.create_text(cx, 40 + offset, text="R O C K E D", font=("Consolas", 32, "bold"), fill=glow_color)

        self.create_text(cx, 40, text="R O C K E D", font=("Consolas", 32, "bold"), fill="#00ff88")
        self.create_text(cx, 80, text="Reconnaissance & Offensive Cybersecurity Kit",
                        font=("Consolas", 11), fill="#00aa66")
        self.create_text(cx, 100, text="for Enumeration & Detection",
                        font=("Consolas", 11), fill="#006644")

        # Version badge
        self.create_text(cx, h - 30, text="[ v1.0.0 | HTB Season 10 Ready ]",
                        font=("Consolas", 9), fill="#444466")

        if self.animating:
            self.after(25, self._draw_frame)

    def stop_animation(self):
        self.animating = False

    def start_animation(self):
        self.animating = True
        self._draw_frame()

        # SpaceX-style logo stripe
        stripe_y = -body_length//4
        stripe_points = [
            (-body_width//2 + 2, stripe_y - 5),
            (body_width//2 - 2, stripe_y - 5),
            (body_width//2 - 2, stripe_y + 5),
            (-body_width//2 + 2, stripe_y + 5)
        ]
        rotated_stripe = [rotate_point(cx + p[0], cy + p[1], cx, cy, rad) for p in stripe_points]
        self.create_polygon(rotated_stripe, fill='#00ff88', outline='')

    def stop_animation(self):
        self.animating = False

    def start_animation(self):
        self.animating = True
        self._draw_frame()


class TerminalOutput(ctk.CTkFrame):
    """Terminal-like output display."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)

        # Header
        header = ctk.CTkLabel(self, text="Terminal Output", font=("Consolas", 12, "bold"),
                             text_color="#00ff88")
        header.pack(anchor="w", padx=10, pady=(10, 5))

        # Text widget for output
        self.text = tk.Text(self, bg='#0d0d0d', fg='#00ff88', font=("Consolas", 10),
                           insertbackground='#00ff88', relief='flat', wrap='word')
        self.text.pack(fill='both', expand=True, padx=10, pady=(0, 10))

        # Scrollbar
        scrollbar = ctk.CTkScrollbar(self.text, command=self.text.yview)
        scrollbar.pack(side='right', fill='y')
        self.text.configure(yscrollcommand=scrollbar.set)

        # Configure tags for colored output
        self.text.tag_configure('info', foreground='#00ff88')
        self.text.tag_configure('warning', foreground='#ffaa00')
        self.text.tag_configure('error', foreground='#ff4444')
        self.text.tag_configure('success', foreground='#44ff44')
        self.text.tag_configure('header', foreground='#00aaff', font=("Consolas", 10, "bold"))

    def write(self, text, tag='info'):
        """Write text to terminal with optional tag."""
        self.text.configure(state='normal')
        self.text.insert('end', text + '\n', tag)
        self.text.see('end')
        self.text.configure(state='disabled')

    def clear(self):
        """Clear terminal output."""
        self.text.configure(state='normal')
        self.text.delete('1.0', 'end')
        self.text.configure(state='disabled')


class ROCKEDApp(ctk.CTk):
    """Main ROCKED Application."""

    def __init__(self):
        super().__init__()

        self.title("ROCKED - Penetration Testing Assistant")
        self.geometry("1400x900")
        self.minsize(1200, 800)

        # Message queue for thread-safe terminal updates
        self.msg_queue = queue.Queue()

        # Initialize modules
        self.sqli_detector = SQLiDetector()
        self.fingerprinter = WebFingerprinter()
        self.vuln_lookup = VulnLookup()
        self.enumerator = Enumerator()

        # Build UI
        self._create_layout()
        self._create_home_tab()
        self._create_sqli_tab()
        self._create_enum_tab()
        self._create_fingerprint_tab()
        self._create_vuln_tab()

        # Process message queue
        self.after(100, self._process_queue)

        # Show disclaimer
        self.after(500, self._show_disclaimer)

    def _create_layout(self):
        """Create main application layout."""
        # Main container
        self.main_container = ctk.CTkFrame(self)
        self.main_container.pack(fill='both', expand=True, padx=10, pady=10)

        # Sidebar
        self.sidebar = ctk.CTkFrame(self.main_container, width=200)
        self.sidebar.pack(side='left', fill='y', padx=(0, 10))
        self.sidebar.pack_propagate(False)

        # Logo/Title in sidebar
        logo_frame = ctk.CTkFrame(self.sidebar, fg_color='transparent')
        logo_frame.pack(fill='x', padx=10, pady=20)

        ctk.CTkLabel(logo_frame, text="🚀 ROCKED", font=("Consolas", 20, "bold"),
                    text_color="#00ff88").pack()
        ctk.CTkLabel(logo_frame, text="v1.0.0", font=("Consolas", 10),
                    text_color="#666666").pack()

        # Navigation buttons
        self.nav_buttons = {}
        nav_items = [
            ("🏠 Home", "home"),
            ("💉 SQLi Detection", "sqli"),
            ("🔍 Enumeration", "enum"),
            ("🖥️ Fingerprint", "fingerprint"),
            ("⚠️ Vuln Lookup", "vuln"),
        ]

        for text, tab_name in nav_items:
            btn = ctk.CTkButton(self.sidebar, text=text, font=("Consolas", 12),
                               anchor='w', height=40, fg_color='transparent',
                               hover_color='#2a2a4a',
                               command=lambda t=tab_name: self._switch_tab(t))
            btn.pack(fill='x', padx=10, pady=2)
            self.nav_buttons[tab_name] = btn

        # Settings section at bottom
        ctk.CTkFrame(self.sidebar, height=2, fg_color='#333333').pack(fill='x', padx=20, pady=20)

        ctk.CTkButton(self.sidebar, text="📖 Documentation", font=("Consolas", 11),
                     fg_color='transparent', hover_color='#2a2a4a', anchor='w',
                     command=self._open_docs).pack(fill='x', padx=10, pady=2)

        ctk.CTkButton(self.sidebar, text="⚙️ Settings", font=("Consolas", 11),
                     fg_color='transparent', hover_color='#2a2a4a', anchor='w',
                     command=self._open_settings).pack(fill='x', padx=10, pady=2)

        # Content area
        self.content_area = ctk.CTkFrame(self.main_container)
        self.content_area.pack(side='left', fill='both', expand=True)

        # Tab frames
        self.tabs = {}
        for tab_name in ['home', 'sqli', 'enum', 'fingerprint', 'vuln']:
            frame = ctk.CTkFrame(self.content_area)
            self.tabs[tab_name] = frame

        # Show home tab by default
        self._switch_tab('home')

    def _switch_tab(self, tab_name):
        """Switch between tabs."""
        # Hide all tabs
        for tab in self.tabs.values():
            tab.pack_forget()

        # Show selected tab
        self.tabs[tab_name].pack(fill='both', expand=True)

        # Update nav button states
        for name, btn in self.nav_buttons.items():
            if name == tab_name:
                btn.configure(fg_color='#2a2a4a')
            else:
                btn.configure(fg_color='transparent')

        # Handle rocket animation
        if hasattr(self, 'rocket_canvas'):
            if tab_name == 'home':
                self.rocket_canvas.start_animation()
            else:
                self.rocket_canvas.stop_animation()

    def _create_home_tab(self):
        """Create home tab with rotating rocket."""
        home = self.tabs['home']

        # Rocket canvas
        self.rocket_canvas = RocketCanvas(home, width=500, height=400)
        self.rocket_canvas.pack(pady=20)

        # Quick stats/info
        info_frame = ctk.CTkFrame(home)
        info_frame.pack(fill='x', padx=50, pady=20)

        stats = [
            ("SQLi Payloads", "150+"),
            ("Fingerprint Signatures", "500+"),
            ("CVE Database", "Live"),
            ("Platform", "Cross-platform")
        ]

        for i, (label, value) in enumerate(stats):
            stat_frame = ctk.CTkFrame(info_frame, fg_color='#1a1a2e')
            stat_frame.pack(side='left', expand=True, fill='both', padx=5, pady=5)
            ctk.CTkLabel(stat_frame, text=value, font=("Consolas", 24, "bold"),
                        text_color="#00ff88").pack(pady=(15, 5))
            ctk.CTkLabel(stat_frame, text=label, font=("Consolas", 11),
                        text_color="#888888").pack(pady=(0, 15))

        # Quick start buttons
        quick_frame = ctk.CTkFrame(home, fg_color='transparent')
        quick_frame.pack(pady=20)

        ctk.CTkButton(quick_frame, text="🚀 Quick Scan", font=("Consolas", 14),
                     width=200, height=50, fg_color='#00aa66',
                     hover_color='#008855',
                     command=self._quick_scan).pack(side='left', padx=10)

        ctk.CTkButton(quick_frame, text="📋 Full Assessment", font=("Consolas", 14),
                     width=200, height=50,
                     command=self._full_assessment).pack(side='left', padx=10)

    def _create_sqli_tab(self):
        """Create SQL injection detection tab."""
        sqli = self.tabs['sqli']

        # Split into left (controls) and right (output)
        left_panel = ctk.CTkFrame(sqli, width=400)
        left_panel.pack(side='left', fill='y', padx=(0, 10), pady=10)
        left_panel.pack_propagate(False)

        right_panel = ctk.CTkFrame(sqli)
        right_panel.pack(side='left', fill='both', expand=True, pady=10, padx=(0, 10))

        # Left panel - Controls
        ctk.CTkLabel(left_panel, text="SQL Injection Detection",
                    font=("Consolas", 16, "bold")).pack(pady=20)

        # Target URL
        ctk.CTkLabel(left_panel, text="Target URL:", font=("Consolas", 11)).pack(anchor='w', padx=20)
        self.sqli_url = ctk.CTkEntry(left_panel, width=350, height=35,
                                     placeholder_text="https://target.com/page?id=1")
        self.sqli_url.pack(padx=20, pady=(5, 15))

        # Detection options
        ctk.CTkLabel(left_panel, text="Detection Methods:", font=("Consolas", 11)).pack(anchor='w', padx=20)

        self.sqli_error_based = ctk.CTkCheckBox(left_panel, text="Error-based Detection")
        self.sqli_error_based.pack(anchor='w', padx=30, pady=2)
        self.sqli_error_based.select()

        self.sqli_boolean_based = ctk.CTkCheckBox(left_panel, text="Boolean-based Detection")
        self.sqli_boolean_based.pack(anchor='w', padx=30, pady=2)
        self.sqli_boolean_based.select()

        self.sqli_time_based = ctk.CTkCheckBox(left_panel, text="Time-based Detection")
        self.sqli_time_based.pack(anchor='w', padx=30, pady=2)

        self.sqli_union_based = ctk.CTkCheckBox(left_panel, text="UNION-based Detection")
        self.sqli_union_based.pack(anchor='w', padx=30, pady=2)

        # Database type hint
        ctk.CTkLabel(left_panel, text="Database Hint (optional):",
                    font=("Consolas", 11)).pack(anchor='w', padx=20, pady=(15, 0))
        self.db_type = ctk.CTkComboBox(left_panel, values=["Auto-detect", "MySQL", "PostgreSQL",
                                                           "MSSQL", "Oracle", "SQLite"])
        self.db_type.pack(padx=20, pady=5)
        self.db_type.set("Auto-detect")

        # Scan buttons
        btn_frame = ctk.CTkFrame(left_panel, fg_color='transparent')
        btn_frame.pack(pady=30)

        ctk.CTkButton(btn_frame, text="🔍 Detect SQLi", font=("Consolas", 12),
                     width=150, height=40, fg_color='#00aa66',
                     command=self._run_sqli_detection).pack(side='left', padx=5)

        ctk.CTkButton(btn_frame, text="🧹 Clear", font=("Consolas", 12),
                     width=100, height=40, fg_color='#666666',
                     command=lambda: self.sqli_terminal.clear()).pack(side='left', padx=5)

        # Payload reference
        ctk.CTkLabel(left_panel, text="Quick Payload Reference:",
                    font=("Consolas", 11, "bold")).pack(anchor='w', padx=20, pady=(20, 5))

        payloads_frame = ctk.CTkFrame(left_panel, fg_color='#1a1a2e')
        payloads_frame.pack(fill='x', padx=20, pady=5)

        sample_payloads = [
            "' OR '1'='1",
            "' OR '1'='1' --",
            "1' ORDER BY 1--",
            "' UNION SELECT NULL--",
            "'; WAITFOR DELAY '0:0:5'--"
        ]

        for payload in sample_payloads:
            pl = ctk.CTkLabel(payloads_frame, text=f"  {payload}", font=("Consolas", 9),
                             text_color="#888888", anchor='w')
            pl.pack(anchor='w', pady=1)

        # Right panel - Terminal output
        self.sqli_terminal = TerminalOutput(right_panel)
        self.sqli_terminal.pack(fill='both', expand=True)

    def _create_enum_tab(self):
        """Create enumeration tab."""
        enum = self.tabs['enum']

        # Split panels
        left_panel = ctk.CTkFrame(enum, width=400)
        left_panel.pack(side='left', fill='y', padx=(0, 10), pady=10)
        left_panel.pack_propagate(False)

        right_panel = ctk.CTkFrame(enum)
        right_panel.pack(side='left', fill='both', expand=True, pady=10, padx=(0, 10))

        # Left panel - Controls
        ctk.CTkLabel(left_panel, text="Web Enumeration",
                    font=("Consolas", 16, "bold")).pack(pady=20)

        # Target
        ctk.CTkLabel(left_panel, text="Target:", font=("Consolas", 11)).pack(anchor='w', padx=20)
        self.enum_target = ctk.CTkEntry(left_panel, width=350, height=35,
                                        placeholder_text="https://target.com or 10.10.10.1")
        self.enum_target.pack(padx=20, pady=(5, 15))

        # Enumeration options
        ctk.CTkLabel(left_panel, text="Enumeration Types:", font=("Consolas", 11)).pack(anchor='w', padx=20)

        self.enum_dirs = ctk.CTkCheckBox(left_panel, text="Directory Enumeration")
        self.enum_dirs.pack(anchor='w', padx=30, pady=2)
        self.enum_dirs.select()

        self.enum_subdomains = ctk.CTkCheckBox(left_panel, text="Subdomain Enumeration")
        self.enum_subdomains.pack(anchor='w', padx=30, pady=2)

        self.enum_ports = ctk.CTkCheckBox(left_panel, text="Port Scanning (common)")
        self.enum_ports.pack(anchor='w', padx=30, pady=2)

        self.enum_headers = ctk.CTkCheckBox(left_panel, text="HTTP Header Analysis")
        self.enum_headers.pack(anchor='w', padx=30, pady=2)
        self.enum_headers.select()

        self.enum_robots = ctk.CTkCheckBox(left_panel, text="Robots.txt / Sitemap")
        self.enum_robots.pack(anchor='w', padx=30, pady=2)
        self.enum_robots.select()

        # Wordlist selection
        ctk.CTkLabel(left_panel, text="Wordlist:", font=("Consolas", 11)).pack(anchor='w', padx=20, pady=(15, 0))
        self.wordlist = ctk.CTkComboBox(left_panel, values=["common.txt (small)", "directory-list-2.3-medium.txt",
                                                            "big.txt", "Custom..."])
        self.wordlist.pack(padx=20, pady=5)
        self.wordlist.set("common.txt (small)")

        # Threads
        ctk.CTkLabel(left_panel, text="Threads:", font=("Consolas", 11)).pack(anchor='w', padx=20, pady=(10, 0))
        self.threads_slider = ctk.CTkSlider(left_panel, from_=1, to=50, number_of_steps=49)
        self.threads_slider.pack(padx=20, pady=5)
        self.threads_slider.set(10)

        # Buttons
        btn_frame = ctk.CTkFrame(left_panel, fg_color='transparent')
        btn_frame.pack(pady=30)

        ctk.CTkButton(btn_frame, text="🔍 Start Enum", font=("Consolas", 12),
                     width=150, height=40, fg_color='#00aa66',
                     command=self._run_enumeration).pack(side='left', padx=5)

        ctk.CTkButton(btn_frame, text="⏹️ Stop", font=("Consolas", 12),
                     width=100, height=40, fg_color='#aa4444',
                     command=self._stop_enumeration).pack(side='left', padx=5)

        # Right panel - Terminal
        self.enum_terminal = TerminalOutput(right_panel)
        self.enum_terminal.pack(fill='both', expand=True)

    def _create_fingerprint_tab(self):
        """Create web fingerprinting tab."""
        fp = self.tabs['fingerprint']

        # Split panels
        left_panel = ctk.CTkFrame(fp, width=400)
        left_panel.pack(side='left', fill='y', padx=(0, 10), pady=10)
        left_panel.pack_propagate(False)

        right_panel = ctk.CTkFrame(fp)
        right_panel.pack(side='left', fill='both', expand=True, pady=10, padx=(0, 10))

        # Left panel
        ctk.CTkLabel(left_panel, text="Web Fingerprinting",
                    font=("Consolas", 16, "bold")).pack(pady=20)

        ctk.CTkLabel(left_panel, text="Target URL:", font=("Consolas", 11)).pack(anchor='w', padx=20)
        self.fp_url = ctk.CTkEntry(left_panel, width=350, height=35,
                                   placeholder_text="https://target.com")
        self.fp_url.pack(padx=20, pady=(5, 15))

        # Detection options
        ctk.CTkLabel(left_panel, text="Detect:", font=("Consolas", 11)).pack(anchor='w', padx=20)

        self.fp_cms = ctk.CTkCheckBox(left_panel, text="CMS (WordPress, Drupal, etc.)")
        self.fp_cms.pack(anchor='w', padx=30, pady=2)
        self.fp_cms.select()

        self.fp_framework = ctk.CTkCheckBox(left_panel, text="Web Frameworks")
        self.fp_framework.pack(anchor='w', padx=30, pady=2)
        self.fp_framework.select()

        self.fp_server = ctk.CTkCheckBox(left_panel, text="Server Software")
        self.fp_server.pack(anchor='w', padx=30, pady=2)
        self.fp_server.select()

        self.fp_os = ctk.CTkCheckBox(left_panel, text="OS Detection")
        self.fp_os.pack(anchor='w', padx=30, pady=2)
        self.fp_os.select()

        self.fp_waf = ctk.CTkCheckBox(left_panel, text="WAF Detection")
        self.fp_waf.pack(anchor='w', padx=30, pady=2)
        self.fp_waf.select()

        self.fp_js = ctk.CTkCheckBox(left_panel, text="JavaScript Libraries")
        self.fp_js.pack(anchor='w', padx=30, pady=2)

        # Buttons
        btn_frame = ctk.CTkFrame(left_panel, fg_color='transparent')
        btn_frame.pack(pady=30)

        ctk.CTkButton(btn_frame, text="🔍 Fingerprint", font=("Consolas", 12),
                     width=150, height=40, fg_color='#00aa66',
                     command=self._run_fingerprint).pack(side='left', padx=5)

        ctk.CTkButton(btn_frame, text="🧹 Clear", font=("Consolas", 12),
                     width=100, height=40, fg_color='#666666',
                     command=lambda: self.fp_terminal.clear()).pack(side='left', padx=5)

        # Right panel - Terminal
        self.fp_terminal = TerminalOutput(right_panel)
        self.fp_terminal.pack(fill='both', expand=True)

    def _create_vuln_tab(self):
        """Create vulnerability lookup tab."""
        vuln = self.tabs['vuln']

        # Split panels
        left_panel = ctk.CTkFrame(vuln, width=400)
        left_panel.pack(side='left', fill='y', padx=(0, 10), pady=10)
        left_panel.pack_propagate(False)

        right_panel = ctk.CTkFrame(vuln)
        right_panel.pack(side='left', fill='both', expand=True, pady=10, padx=(0, 10))

        # Left panel
        ctk.CTkLabel(left_panel, text="Vulnerability Lookup",
                    font=("Consolas", 16, "bold")).pack(pady=20)

        ctk.CTkLabel(left_panel, text="Search by:", font=("Consolas", 11)).pack(anchor='w', padx=20)

        self.vuln_search_type = ctk.CTkSegmentedButton(left_panel,
                                                        values=["Product", "CVE ID", "Keyword"])
        self.vuln_search_type.pack(padx=20, pady=10)
        self.vuln_search_type.set("Product")

        ctk.CTkLabel(left_panel, text="Search Query:", font=("Consolas", 11)).pack(anchor='w', padx=20)
        self.vuln_query = ctk.CTkEntry(left_panel, width=350, height=35,
                                       placeholder_text="e.g., Apache 2.4.49 or CVE-2021-41773")
        self.vuln_query.pack(padx=20, pady=(5, 15))

        # Filters
        ctk.CTkLabel(left_panel, text="Filters:", font=("Consolas", 11)).pack(anchor='w', padx=20)

        self.vuln_critical = ctk.CTkCheckBox(left_panel, text="Critical (CVSS 9.0+)")
        self.vuln_critical.pack(anchor='w', padx=30, pady=2)

        self.vuln_high = ctk.CTkCheckBox(left_panel, text="High (CVSS 7.0-8.9)")
        self.vuln_high.pack(anchor='w', padx=30, pady=2)
        self.vuln_high.select()

        self.vuln_exploit_avail = ctk.CTkCheckBox(left_panel, text="Exploit Available")
        self.vuln_exploit_avail.pack(anchor='w', padx=30, pady=2)
        self.vuln_exploit_avail.select()

        # Buttons
        btn_frame = ctk.CTkFrame(left_panel, fg_color='transparent')
        btn_frame.pack(pady=30)

        ctk.CTkButton(btn_frame, text="🔍 Search", font=("Consolas", 12),
                     width=150, height=40, fg_color='#00aa66',
                     command=self._run_vuln_lookup).pack(side='left', padx=5)

        ctk.CTkButton(btn_frame, text="🧹 Clear", font=("Consolas", 12),
                     width=100, height=40, fg_color='#666666',
                     command=lambda: self.vuln_terminal.clear()).pack(side='left', padx=5)

        # Quick links
        ctk.CTkLabel(left_panel, text="Quick Links:",
                    font=("Consolas", 11, "bold")).pack(anchor='w', padx=20, pady=(20, 5))

        links = [
            ("Exploit-DB", "https://exploit-db.com"),
            ("NVD", "https://nvd.nist.gov"),
            ("CVE Details", "https://cvedetails.com"),
            ("GitHub PoCs", "https://github.com/search?q=CVE+POC")
        ]

        for name, url in links:
            ctk.CTkButton(left_panel, text=f"🔗 {name}", font=("Consolas", 10),
                         fg_color='transparent', hover_color='#2a2a4a', anchor='w',
                         command=lambda u=url: webbrowser.open(u)).pack(anchor='w', padx=20, pady=1)

        # Right panel - Terminal
        self.vuln_terminal = TerminalOutput(right_panel)
        self.vuln_terminal.pack(fill='both', expand=True)

    def _process_queue(self):
        """Process message queue for thread-safe terminal updates."""
        try:
            while True:
                terminal, msg, tag = self.msg_queue.get_nowait()
                terminal.write(msg, tag)
        except queue.Empty:
            pass
        self.after(100, self._process_queue)

    def _log(self, terminal, msg, tag='info'):
        """Thread-safe logging to terminal."""
        self.msg_queue.put((terminal, msg, tag))

    def _show_disclaimer(self):
        """Show legal disclaimer."""
        disclaimer = ctk.CTkToplevel(self)
        disclaimer.title("⚠️ Legal Disclaimer")
        disclaimer.geometry("500x400")
        disclaimer.transient(self)
        disclaimer.grab_set()

        text = """
LEGAL DISCLAIMER

ROCKED is designed for AUTHORIZED security testing only.

By using this tool, you agree to:

1. Only test systems you own or have explicit
   written permission to test

2. Comply with all applicable local, state,
   and federal laws

3. Use this tool responsibly and ethically

4. Accept full responsibility for your actions

Unauthorized access to computer systems is
illegal and may result in criminal prosecution.

This tool is provided "AS IS" without warranty.
The developers are not responsible for any
misuse or damage caused by this tool.
        """

        ctk.CTkLabel(disclaimer, text=text, font=("Consolas", 11),
                    justify='left').pack(pady=20, padx=20)

        ctk.CTkButton(disclaimer, text="I Understand and Accept",
                     command=disclaimer.destroy,
                     fg_color='#00aa66').pack(pady=10)

    def _run_sqli_detection(self):
        """Run SQL injection detection."""
        url = self.sqli_url.get().strip()
        if not url:
            self.sqli_terminal.write("[!] Please enter a target URL", 'error')
            return

        self.sqli_terminal.write(f"\n{'='*60}", 'header')
        self.sqli_terminal.write(f"[*] Starting SQLi Detection on: {url}", 'header')
        self.sqli_terminal.write(f"{'='*60}\n", 'header')

        # Run detection in background thread
        def detect():
            methods = {
                'error': self.sqli_error_based.get(),
                'boolean': self.sqli_boolean_based.get(),
                'time': self.sqli_time_based.get(),
                'union': self.sqli_union_based.get()
            }
            db_hint = self.db_type.get()

            self.sqli_detector.detect(url, methods, db_hint,
                                      lambda msg, tag: self._log(self.sqli_terminal, msg, tag))

        threading.Thread(target=detect, daemon=True).start()

    def _run_enumeration(self):
        """Run web enumeration."""
        target = self.enum_target.get().strip()
        if not target:
            self.enum_terminal.write("[!] Please enter a target", 'error')
            return

        self.enum_terminal.write(f"\n{'='*60}", 'header')
        self.enum_terminal.write(f"[*] Starting Enumeration on: {target}", 'header')
        self.enum_terminal.write(f"{'='*60}\n", 'header')

        def enum():
            options = {
                'dirs': self.enum_dirs.get(),
                'subdomains': self.enum_subdomains.get(),
                'ports': self.enum_ports.get(),
                'headers': self.enum_headers.get(),
                'robots': self.enum_robots.get()
            }
            threads = int(self.threads_slider.get())

            self.enumerator.enumerate(target, options, threads,
                                      lambda msg, tag: self._log(self.enum_terminal, msg, tag))

        threading.Thread(target=enum, daemon=True).start()

    def _stop_enumeration(self):
        """Stop running enumeration."""
        self.enumerator.stop()
        self.enum_terminal.write("[!] Enumeration stopped by user", 'warning')

    def _run_fingerprint(self):
        """Run web fingerprinting."""
        url = self.fp_url.get().strip()
        if not url:
            self.fp_terminal.write("[!] Please enter a target URL", 'error')
            return

        self.fp_terminal.write(f"\n{'='*60}", 'header')
        self.fp_terminal.write(f"[*] Fingerprinting: {url}", 'header')
        self.fp_terminal.write(f"{'='*60}\n", 'header')

        def fingerprint():
            options = {
                'cms': self.fp_cms.get(),
                'framework': self.fp_framework.get(),
                'server': self.fp_server.get(),
                'os': self.fp_os.get(),
                'waf': self.fp_waf.get(),
                'js': self.fp_js.get()
            }

            self.fingerprinter.fingerprint(url, options,
                                           lambda msg, tag: self._log(self.fp_terminal, msg, tag))

        threading.Thread(target=fingerprint, daemon=True).start()

    def _run_vuln_lookup(self):
        """Run vulnerability lookup."""
        query = self.vuln_query.get().strip()
        if not query:
            self.vuln_terminal.write("[!] Please enter a search query", 'error')
            return

        self.vuln_terminal.write(f"\n{'='*60}", 'header')
        self.vuln_terminal.write(f"[*] Searching vulnerabilities for: {query}", 'header')
        self.vuln_terminal.write(f"{'='*60}\n", 'header')

        def lookup():
            search_type = self.vuln_search_type.get().lower()
            filters = {
                'critical': self.vuln_critical.get(),
                'high': self.vuln_high.get(),
                'exploit_avail': self.vuln_exploit_avail.get()
            }

            self.vuln_lookup.search(query, search_type, filters,
                                    lambda msg, tag: self._log(self.vuln_terminal, msg, tag))

        threading.Thread(target=lookup, daemon=True).start()

    def _quick_scan(self):
        """Perform quick scan - basic fingerprint + header analysis."""
        # TODO: Implement quick scan dialog
        pass

    def _full_assessment(self):
        """Perform full assessment - all modules."""
        # TODO: Implement full assessment dialog
        pass

    def _open_docs(self):
        """Open documentation."""
        webbrowser.open("https://github.com/yourusername/ROCKED")

    def _open_settings(self):
        """Open settings dialog."""
        # TODO: Implement settings
        pass


if __name__ == "__main__":
    app = ROCKEDApp()
    app.mainloop()
