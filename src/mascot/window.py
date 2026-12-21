import json
import math
import os
import sys
import time
import tkinter as tk
from tkinter import font, ttk

root = tk.Tk()
root.title("Kuda")
root.resizable(False, False)
root.configure(bg="#fff9ed", padx=20, pady=14)
stage = tk.Canvas(root, width=420, height=174, bg="#fff9ed", highlightthickness=0)
stage.grid(row=0, column=0, columnspan=2)
shadow = stage.create_oval(0, 0, 0, 0, fill="#eadbc4", outline="")
model = json.loads(os.environ["KUDA_FOX"])


# Revolve each profile around Y. The fox faces +Z, towards the camera.
def mesh(part):
    bone, shape, color, x, y, z, w, h, d = part
    points = []
    faces = []
    for row, (height, radius) in enumerate(model["profiles"][shape]):
        for i in range(8):
            angle = math.tau * i / 8
            points.append((x + w*radius*math.sin(angle), y + h*height,
                           z + d*radius*math.cos(angle)))
            if row:
                a = (row-1)*8 + i
                b = (row-1)*8 + (i+1)%8
                faces.append((a, b, b+8, a+8))
    return bone, points, faces, bytes.fromhex(model["colors"][color][1:])


parts = [mesh(part) for part in model["parts"]]
polygons = []
start = time.monotonic()
stopped = None


def draw():
    t = stopped if stopped is not None else time.monotonic() - start
    phase = t * math.tau / 8
    center = 210 + 108 * math.sin(phase)
    yaw = 1.06 * math.tanh(4 * math.cos(phase)) if stopped is None else 0
    s, c = math.sin(yaw), math.cos(yaw)
    stride = (center - 210) / 8
    swing = 0.27 * math.sin(stride)
    lift = 0.19 * math.cos(stride)
    bob = 0.07 * abs(math.cos(stride))
    offsets = {
        "body": (0, bob, 0), "head": (0, bob*1.5, 0),
        "tail": (0.36*math.sin(4*t), bob + 0.1*math.sin(5*t), 0),
        "a": (0, max(0, lift), swing), "b": (0, max(0, -lift), -swing)
    }
    if stopped is not None:
        offsets = dict.fromkeys(offsets, (0, 0, 0))
    stage.coords(shadow, center-54, 144, center+54, 160)
    visible = []
    for bone, points, faces, color in parts:
        dx, dy, dz = offsets[bone]
        projected = []
        for x, y, z in points:
            depth = (z+dz)*c - (x+dx)*s
            projected.append((center + 38*((x+dx)*c + (z+dz)*s),
                              151 - 38*(y+dy) + 7*depth, depth + 0.184*(y+dy)))
        for a, b, f, g in faces:
            # Diagonals also work at the poles where two corners coincide.
            p, q, r, u = projected[a], projected[b], projected[f], projected[g]
            ax, ay = r[0]-p[0], p[1]-r[1]
            bx, by = u[0]-q[0], q[1]-u[1]
            nz = ax*by - ay*bx
            if nz <= 0:
                continue
            az, bz = 38*(r[2]-p[2]), 38*(u[2]-q[2])
            nx, ny = ay*bz - az*by, az*bx - ax*bz
            light = 0.68 + 0.39*max(0, (-0.42*nx+0.75*ny+0.51*nz)/math.hypot(nx, ny, nz))
            fill = "#%02x%02x%02x" % tuple(min(255, round(v*light)) for v in color)
            visible.append((p[2]+q[2]+r[2]+u[2], p[:2]+q[:2]+r[:2]+u[:2], fill))
    while len(polygons) < len(visible):
        polygons.append(stage.create_polygon(0, 0, 0, 0, 0, 0, outline=""))
    for item, (_, coords, fill) in zip(polygons, sorted(visible)):
        stage.coords(item, *coords)
        stage.itemconfigure(item, fill=fill)
    for item in polygons[len(visible):]:
        stage.itemconfigure(item, fill="")
    if stopped is None:
        root.after(40, draw)


families = set(font.families())
japanese = next((face for face in ("Noto Sans CJK JP", "Noto Sans JP", "IPAGothic", "TakaoGothic")
                 if face in families), None)
style = dict(bg="#fff9ed", font=(japanese or "Sans", 12, "bold"))
tk.Label(root, text=os.environ["KUDA_WATCH"], wraplength=240, fg="#10746e",
         **style).grid(row=1, column=0, sticky="w")
status = tk.Label(root, text="診断中…" if japanese else "Checking...", fg="#442d35", **style)
status.grid(row=1, column=1, sticky="e")
bar = ttk.Progressbar(root, mode="indeterminate")
bar.grid(row=2, column=0, columnspan=2, sticky="ew", pady=6)
bar.start()


def finish(stream, mask):
    global stopped
    root.deletefilehandler(stream)
    result = stream.read(1)
    if not result:
        root.destroy()
        return
    stopped = time.monotonic() - start
    bar.stop()
    bar.configure(mode="determinate", value=100 if result == b"1" else 0)
    if result == b"1":
        status.configure(text="診断完了" if japanese else "Done", fg="#10746e")
    else:
        status.configure(text="診断に失敗" if japanese else "Failed", fg="#b33a28")
    root.after(3000, root.destroy)


root.createfilehandler(sys.stdin.buffer, tk.READABLE, finish)
draw()
root.mainloop()
