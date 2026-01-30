"""
3D Rocket Renderer for ROCKED
Creates a rotating 3D wireframe/point-cloud style Falcon 9 rocket
"""

import math
import random
from typing import List, Tuple
import time


class Rocket3D:
    """3D Rocket model with rotation and rendering."""

    def __init__(self):
        self.vertices = []
        self.edges = []
        self.particles = []
        self.angle_y = 0
        self.angle_x = 15  # Slight tilt
        self.generate_rocket_mesh()
        self.generate_exhaust_particles()

    def generate_rocket_mesh(self):
        """Generate 3D vertices for a Falcon 9-style rocket."""
        self.vertices = []
        self.edges = []

        # Rocket parameters
        body_radius = 15
        body_height = 120
        nose_height = 40
        fin_size = 20
        segments = 16  # Number of segments around the cylinder

        # Generate body cylinder vertices
        for i in range(segments):
            angle = (2 * math.pi * i) / segments

            # Bottom of body
            x = body_radius * math.cos(angle)
            z = body_radius * math.sin(angle)
            self.vertices.append([x, body_height / 2, z])

            # Top of body (where nose starts)
            self.vertices.append([x, -body_height / 2, z])

        # Generate nose cone vertices
        nose_segments = 8
        for j in range(1, nose_segments):
            progress = j / nose_segments
            current_radius = body_radius * (1 - progress * 0.9)
            y = -body_height / 2 - (nose_height * progress)

            for i in range(segments):
                angle = (2 * math.pi * i) / segments
                x = current_radius * math.cos(angle)
                z = current_radius * math.sin(angle)
                self.vertices.append([x, y, z])

        # Nose tip
        self.vertices.append([0, -body_height / 2 - nose_height, 0])
        nose_tip_idx = len(self.vertices) - 1

        # Generate edges for body
        for i in range(segments):
            next_i = (i + 1) % segments
            # Vertical edges
            self.edges.append((i * 2, i * 2 + 1))
            # Horizontal edges (top ring)
            self.edges.append((i * 2, next_i * 2))
            # Horizontal edges (bottom ring)
            self.edges.append((i * 2 + 1, next_i * 2 + 1))

        # Generate edges for nose cone
        body_verts = segments * 2
        for j in range(nose_segments - 1):
            for i in range(segments):
                next_i = (i + 1) % segments
                curr_idx = body_verts + j * segments + i
                next_idx = body_verts + j * segments + next_i

                if j < nose_segments - 2:
                    # Horizontal edges
                    self.edges.append((curr_idx, next_idx))
                    # Connect to next ring
                    self.edges.append((curr_idx, curr_idx + segments))

        # Connect to nose tip
        last_ring_start = body_verts + (nose_segments - 2) * segments
        for i in range(segments):
            if last_ring_start + i < nose_tip_idx:
                self.edges.append((last_ring_start + i, nose_tip_idx))

        # Add fins (4 fins at 90-degree intervals)
        fin_base_y = body_height / 2 - 10
        for fin_idx in range(4):
            fin_angle = (math.pi / 2) * fin_idx

            # Fin vertices
            fx = (body_radius + 2) * math.cos(fin_angle)
            fz = (body_radius + 2) * math.sin(fin_angle)

            # Outer fin point
            fox = (body_radius + fin_size) * math.cos(fin_angle)
            foz = (body_radius + fin_size) * math.sin(fin_angle)

            v1 = len(self.vertices)
            self.vertices.append([fx, fin_base_y - 5, fz])  # Top attach
            self.vertices.append([fx, fin_base_y + 15, fz])  # Bottom attach
            self.vertices.append([fox, fin_base_y + 20, foz])  # Outer bottom

            self.edges.append((v1, v1 + 1))
            self.edges.append((v1 + 1, v1 + 2))
            self.edges.append((v1 + 2, v1))

        # Add grid legs (landing legs in deployed position)
        leg_base_y = body_height / 2
        for leg_idx in range(4):
            leg_angle = (math.pi / 2) * leg_idx + (math.pi / 4)

            lx = body_radius * math.cos(leg_angle)
            lz = body_radius * math.sin(leg_angle)

            # Leg end point (extended)
            lex = (body_radius + 25) * math.cos(leg_angle)
            lez = (body_radius + 25) * math.sin(leg_angle)

            v1 = len(self.vertices)
            self.vertices.append([lx, leg_base_y - 5, lz])
            self.vertices.append([lex, leg_base_y + 30, lez])

            self.edges.append((v1, v1 + 1))

        # Add some detail lines on body (SpaceX style markings)
        detail_y_positions = [-body_height / 4, 0, body_height / 4]
        for dy in detail_y_positions:
            for i in range(0, segments, 2):
                angle1 = (2 * math.pi * i) / segments
                angle2 = (2 * math.pi * (i + 1)) / segments

                v1 = len(self.vertices)
                self.vertices.append([body_radius * 1.01 * math.cos(angle1), dy, body_radius * 1.01 * math.sin(angle1)])
                self.vertices.append([body_radius * 1.01 * math.cos(angle2), dy, body_radius * 1.01 * math.sin(angle2)])
                self.edges.append((v1, v1 + 1))

    def generate_exhaust_particles(self):
        """Generate exhaust particle positions."""
        self.particles = []
        for _ in range(50):
            # Random position in exhaust cone
            angle = random.uniform(0, 2 * math.pi)
            spread = random.uniform(0, 15)
            y_offset = random.uniform(0, 60)

            x = spread * math.cos(angle)
            z = spread * math.sin(angle)
            y = 60 + y_offset + (spread * 0.5)  # Body bottom + offset

            speed = random.uniform(1, 3)
            self.particles.append({
                'x': x, 'y': y, 'z': z,
                'speed': speed,
                'life': random.uniform(0, 1),
                'size': random.uniform(1, 3)
            })

    def rotate_point(self, point: List[float]) -> Tuple[float, float, float]:
        """Rotate a 3D point around Y and X axes."""
        x, y, z = point

        # Rotate around Y axis
        cos_y = math.cos(self.angle_y)
        sin_y = math.sin(self.angle_y)
        x_rot = x * cos_y - z * sin_y
        z_rot = x * sin_y + z * cos_y

        # Rotate around X axis
        cos_x = math.cos(math.radians(self.angle_x))
        sin_x = math.sin(math.radians(self.angle_x))
        y_rot = y * cos_x - z_rot * sin_x
        z_final = y * sin_x + z_rot * cos_x

        return x_rot, y_rot, z_final

    def project(self, point: Tuple[float, float, float], cx: int, cy: int,
                scale: float = 2.0, distance: float = 300) -> Tuple[int, int, float]:
        """Project 3D point to 2D screen coordinates with perspective."""
        x, y, z = point

        # Simple perspective projection
        factor = distance / (distance + z)
        screen_x = int(cx + x * scale * factor)
        screen_y = int(cy + y * scale * factor)

        return screen_x, screen_y, z

    def update(self, delta_time: float = 0.03):
        """Update rotation and particles."""
        self.angle_y += 0.02  # Rotate around Y axis

        # Update exhaust particles
        for particle in self.particles:
            particle['y'] += particle['speed']
            particle['life'] -= 0.02

            if particle['life'] <= 0 or particle['y'] > 150:
                # Reset particle
                angle = random.uniform(0, 2 * math.pi)
                spread = random.uniform(0, 10)
                particle['x'] = spread * math.cos(angle)
                particle['z'] = spread * math.sin(angle)
                particle['y'] = 60 + spread * 0.3
                particle['life'] = 1.0
                particle['speed'] = random.uniform(1, 3)

    def get_render_data(self, cx: int, cy: int, scale: float = 2.0) -> dict:
        """Get all data needed to render the rocket."""
        # Transform and project all vertices
        projected_vertices = []
        for vertex in self.vertices:
            rotated = self.rotate_point(vertex)
            projected = self.project(rotated, cx, cy, scale)
            projected_vertices.append(projected)

        # Sort edges by average Z depth (for proper rendering order)
        edge_data = []
        for edge in self.edges:
            v1, v2 = edge
            if v1 < len(projected_vertices) and v2 < len(projected_vertices):
                p1 = projected_vertices[v1]
                p2 = projected_vertices[v2]
                avg_z = (p1[2] + p2[2]) / 2
                edge_data.append({
                    'start': (p1[0], p1[1]),
                    'end': (p2[0], p2[1]),
                    'z': avg_z
                })

        # Sort by Z (back to front)
        edge_data.sort(key=lambda e: e['z'], reverse=True)

        # Project particles
        particle_data = []
        for particle in self.particles:
            rotated = self.rotate_point([particle['x'], particle['y'], particle['z']])
            projected = self.project(rotated, cx, cy, scale)
            particle_data.append({
                'x': projected[0],
                'y': projected[1],
                'size': particle['size'] * particle['life'],
                'life': particle['life']
            })

        return {
            'edges': edge_data,
            'particles': particle_data,
            'vertices': projected_vertices
        }


class StarField:
    """Animated starfield background."""

    def __init__(self, width: int, height: int, num_stars: int = 150):
        self.width = width
        self.height = height
        self.stars = []

        for _ in range(num_stars):
            self.stars.append({
                'x': random.randint(0, width),
                'y': random.randint(0, height),
                'z': random.uniform(0.1, 1.0),  # Depth
                'twinkle_phase': random.uniform(0, 2 * math.pi)
            })

    def update(self, delta_time: float = 0.03):
        """Update star twinkle."""
        for star in self.stars:
            star['twinkle_phase'] += 0.05

    def get_render_data(self) -> List[dict]:
        """Get star render data."""
        result = []
        current_time = time.time()

        for star in self.stars:
            # Twinkle effect
            brightness = 0.5 + 0.5 * math.sin(star['twinkle_phase'])
            size = 1 + star['z'] * 2

            result.append({
                'x': star['x'],
                'y': star['y'],
                'size': size,
                'brightness': brightness * star['z']
            })

        return result
