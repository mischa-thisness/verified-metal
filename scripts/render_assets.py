#!/usr/bin/env python3
"""
Render 2x-supersampled #000000 OLED-Neon visual suite for Verified Metal:
  - docs/assets/hero-banner.png    (1600 x 520)  -- WebGL2 3D Raymarched Neon Glass Tubes + Obsidian Silicon Sculpture
  - docs/assets/social-preview.png (1280 x 640)  -- GitHub OpenGraph Card (same 3D raymarched neon sculpture)
  - docs/assets/architecture.png   (1600 x 1000) -- High-voltage OLED-Neon Architecture & Verification Signal Flow
  - docs/assets/stack-collapse.png (1600 x 840)  -- High-voltage OLED-Neon 9-Layer Legacy Stack vs. Verified Metal

Uses headless Chrome/Chromium WebGL2 (SwiftShader) + Pillow exact 2x Lanczos supersampling.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "docs" / "assets"


def find_browser() -> str:
    candidates = [
        os.environ.get("CHROME_BIN", ""),
        shutil.which("google-chrome") or "",
        shutil.which("chromium") or "",
        shutil.which("chrome") or "",
        shutil.which("msedge") or "",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    for c in candidates:
        if c and Path(c).exists():
            return c
    raise RuntimeError("No headless Chromium/Chrome/Edge binary found.")


COMMON_CSS = """
  @font-face {
    font-family: "Google Sans Code";
    src: url("FONT_URI") format("woff2");
    font-weight: 400 700;
    font-style: normal;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    background: #000000;
    color: #F4F4F5;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Inter, Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    overflow: hidden;
  }
  .mono {
    font-family: 'Google Sans Code', 'Cascadia Code', 'JetBrains Mono', Consolas, monospace;
  }
"""


# Photorealistic 3D WebGL2 Fragment Shader Raymarcher:
# Beveled smoked-obsidian silicon die + layered crystal prisms pierced by interlocking
# glowing electric-cyan (#00F0FF) & neon-emerald (#00FF9D) borosilicate plasma glass tubes!
WEBGL_NEON_SHADER_JS = r"""
(function() {
  const canvas = document.getElementById('neon-gl');
  const gl = canvas.getContext('webgl2', { antialias: true, preserveDrawingBuffer: true });
  if (!gl) return;

  const vsSrc = `#version 300 es
    in vec2 aPos;
    out vec2 vUv;
    void main() {
      vUv = aPos * 0.5 + 0.5;
      gl_Position = vec4(aPos, 0.0, 1.0);
    }
  `;

  const fsSrc = `#version 300 es
    precision highp float;
    in vec2 vUv;
    out vec4 fragColor;
    uniform vec2 uRes;
    uniform vec2 uCenter;
    uniform float uScale;

    mat2 rot(float a) {
      float c = cos(a), s = sin(a);
      return mat2(c, -s, s, c);
    }

    float sdRoundBox(vec3 p, vec3 b, float r) {
      vec3 q = abs(p) - b;
      return length(max(q, 0.0)) + min(max(q.x, max(q.y, q.z)), 0.0) - r;
    }

    float sdCapsule(vec3 p, vec3 a, vec3 b, float r) {
      vec3 pa = p - a, ba = b - a;
      float h = clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0);
      return length(pa - ba * h) - r;
    }

    float sdOctahedron(vec3 p, float s) {
      p = abs(p);
      float m = p.x + p.y + p.z - s;
      vec3 q;
      if (3.0 * p.x < m) q = p.xyz;
      else if (3.0 * p.y < m) q = p.yzx;
      else if (3.0 * p.z < m) q = p.zxy;
      else return m * 0.57735027;
      float k = clamp(0.5 * (q.z - q.y + s), 0.0, s);
      return length(vec3(q.x, q.y - s + k, q.z - k));
    }

    float sdTorus(vec3 p, vec2 t) {
      vec2 q = vec2(length(p.xz) - t.x, p.y);
      return length(q) - t.y;
    }

    // Transform into top-down isometric studio chip view (showing beveled top crystal & glowing plasma bus!)
    vec3 toSculpture(vec3 p) {
      p.xy *= rot(-0.08);
      p.yz *= rot(-0.78);
      p.xz *= rot(-0.785398);
      return p;
    }

    // Returns distances for obsidian crystal and electric cyan / emerald glass neon tubes
    float dCyanTube(vec3 p) {
      float d = 1e5;
      float r = 0.064;
      // Outer glowing coiled circuit rail cage around top chip bevel
      float s = 1.24;
      float h = 0.28;
      d = min(d, sdCapsule(p, vec3(-s, h, -s), vec3( s, h, -s), r));
      d = min(d, sdCapsule(p, vec3( s, h, -s), vec3( s, h,  s), r));
      d = min(d, sdCapsule(p, vec3( s, h,  s), vec3(-s, h,  s), r));
      d = min(d, sdCapsule(p, vec3(-s, h,  s), vec3(-s, h, -s), r));

      // Second parallel outer stepped neon rail
      float s2 = 1.62;
      float h2 = -0.08;
      d = min(d, sdCapsule(p, vec3(-s2, h2, -s2), vec3( s2, h2, -s2), r * 0.88));
      d = min(d, sdCapsule(p, vec3( s2, h2, -s2), vec3( s2, h2,  s2), r * 0.88));
      d = min(d, sdCapsule(p, vec3( s2, h2,  s2), vec3(-s2, h2,  s2), r * 0.88));
      d = min(d, sdCapsule(p, vec3(-s2, h2,  s2), vec3(-s2, h2, -s2), r * 0.88));

      // Diagonal bus struts linking outer and upper crystal decks
      d = min(d, sdCapsule(p, vec3(-s, h, -s), vec3(-s2, h2, -s2), r * 0.85));
      d = min(d, sdCapsule(p, vec3( s, h, -s), vec3( s2, h2, -s2), r * 0.85));
      d = min(d, sdCapsule(p, vec3( s, h,  s), vec3( s2, h2,  s2), r * 0.85));
      d = min(d, sdCapsule(p, vec3(-s, h,  s), vec3(-s2, h2,  s2), r * 0.85));

      // Blazing central diagonal optical waveguide tube inside the recessed crystal core (like physproof-system!)
      d = min(d, sdCapsule(p, vec3(-0.62, 0.56, -0.62), vec3(0.62, 0.56, 0.62), 0.115));

      // High-density glowing plasma lead pins extending cleanly from all 4 flanks
      for (int i = -2; i <= 2; i++) {
        float fi = float(i) * 0.42;
        d = min(d, sdCapsule(p, vec3(fi, -0.14,  1.25), vec3(fi, -0.22,  2.18), 0.044));
        d = min(d, sdCapsule(p, vec3(fi, -0.14, -1.25), vec3(fi, -0.22, -2.18), 0.044));
        d = min(d, sdCapsule(p, vec3( 1.25, -0.14, fi), vec3( 2.18, -0.22, fi), 0.044));
        d = min(d, sdCapsule(p, vec3(-1.25, -0.14, fi), vec3(-2.18, -0.22, fi), 0.044));
      }
      return d;
    }

    float dEmeraldTube(vec3 p) {
      float d = 1e5;
      // Inner recessed emerald-mint plasma ring framing the central silicon core
      float s = 0.86;
      float h = 0.44;
      float r = 0.056;
      d = min(d, sdCapsule(p, vec3(-s, h, -s), vec3( s, h, -s), r));
      d = min(d, sdCapsule(p, vec3( s, h, -s), vec3( s, h,  s), r));
      d = min(d, sdCapsule(p, vec3( s, h,  s), vec3(-s, h,  s), r));
      d = min(d, sdCapsule(p, vec3(-s, h,  s), vec3(-s, h, -s), r));
      // Cross waveguide filaments over the crystal facets
      d = min(d, sdTorus(p - vec3(0.0, 0.52, 0.0), vec2(0.56, 0.036)));
      return d;
    }

    float dObsidian(vec3 p) {
      // Heavy multi-tier smoked obsidian glass silicon package
      float base = sdRoundBox(p - vec3(0.0, -0.20, 0.0), vec3(1.66, 0.22, 1.66), 0.08);
      float mid  = sdRoundBox(p - vec3(0.0,  0.14, 0.0), vec3(1.22, 0.20, 1.22), 0.08);
      // Recessed bevelled diamond crystal well around center plasma waveguide
      float coreOuter = sdRoundBox(p - vec3(0.0, 0.42, 0.0), vec3(0.84, 0.16, 0.84), 0.06);
      float coreCut   = sdRoundBox(p - vec3(0.0, 0.56, 0.0), vec3(0.56, 0.18, 0.56), 0.04);
      float bezel = max(coreOuter, -coreCut);

      // Sharp faceted obsidian corner clamps locking the plasma tubes
      vec3 cp = vec3(abs(p.x), p.y, abs(p.z)) - vec3(1.24, 0.28, 1.24);
      float corners = sdOctahedron(cp, 0.30);

      vec3 cp2 = vec3(abs(p.x), p.y, abs(p.z)) - vec3(1.62, -0.08, 1.62);
      float corners2 = sdOctahedron(cp2, 0.26);

      float d = min(base, mid);
      d = min(d, bezel);
      d = min(d, corners);
      d = min(d, corners2);
      return d;
    }

    vec2 mapScene(vec3 wp) {
      vec3 p = toSculpture(wp);
      float dObs = dObsidian(p);
      float dCy  = dCyanTube(p);
      float dEm  = dEmeraldTube(p);

      // matId: 1.0 = obsidian crystal, 2.0 = cyan neon tube, 3.0 = emerald neon tube
      float d = dObs;
      float m = 1.0;
      if (dCy < d) { d = dCy; m = 2.0; }
      if (dEm < d) { d = dEm; m = 3.0; }
      return vec2(d, m);
    }

    vec3 calcNormal(vec3 p) {
      vec2 e = vec2(0.0018, -0.0018);
      return normalize(
        e.xyy * mapScene(p + e.xyy).x +
        e.yyx * mapScene(p + e.yyx).x +
        e.yxy * mapScene(p + e.yxy).x +
        e.xxx * mapScene(p + e.xxx).x
      );
    }

    void main() {
      vec2 aspect = vec2(uRes.x / uRes.y, 1.0);
      vec2 uv = (vUv - uCenter) * aspect * uScale;

      vec3 ro = vec3(0.0, 0.05, 3.65);
      vec3 rd = normalize(vec3(uv, -1.65));

      float t = 0.0;
      float hitMat = 0.0;
      vec3 glowCyan = vec3(0.0);
      vec3 glowEmer = vec3(0.0);

      for (int i = 0; i < 120; i++) {
        vec3 pos = ro + rd * t;
        vec3 sp = toSculpture(pos);
        float dCy = dCyanTube(sp);
        float dEm = dEmeraldTube(sp);
        float dObs = dObsidian(sp);

        // Volumetric plasma bloom accumulation around neon glass tubes
        float gc = 0.015 / (0.016 + dCy * dCy * 8.5);
        float ge = 0.013 / (0.018 + dEm * dEm * 9.5);
        glowCyan += vec3(0.02, 0.86, 1.00) * gc * 0.16;
        glowEmer += vec3(0.02, 1.00, 0.62) * ge * 0.15;

        float d = min(dObs, min(dCy, dEm));
        if (d < 0.0014) {
          hitMat = (dCy <= dObs && dCy <= dEm) ? 2.0 : ((dEm <= dObs) ? 3.0 : 1.0);
          break;
        }
        if (t > 11.0) break;
        t += max(d * 0.70, 0.010);
      }

      vec3 col = vec3(0.0);

      if (hitMat > 0.5) {
        vec3 pos = ro + rd * t;
        vec3 nor = calcNormal(pos);
        vec3 sp  = toSculpture(pos);
        vec3 viewDir = -rd;
        float fresnel = pow(1.0 - max(dot(nor, viewDir), 0.0), 3.2);

        if (hitMat > 1.5) {
          // Incandescent plasma-filled glass tube: blazing white filament core + saturated neon glass edge
          float core = pow(max(dot(nor, viewDir), 0.0), 1.45);
          vec3 tubeCol = (hitMat < 2.5)
            ? mix(vec3(0.00, 0.82, 1.00), vec3(0.98, 1.00, 1.00), core)
            : mix(vec3(0.00, 0.96, 0.60), vec3(0.94, 1.00, 0.96), core);
          col = tubeCol * (2.1 + core * 1.6);
        } else {
          // Dark smoked obsidian glass prism reflecting surrounding neon tubes
          float dCy = dCyanTube(sp);
          float dEm = dEmeraldTube(sp);
          vec3 refl = reflect(rd, nor);

          // Sample reflections toward key neon directions
          vec3 keyL1 = normalize(vec3(0.55, 0.92, 0.45));
          vec3 keyL2 = normalize(vec3(-0.75, 0.45, 0.60));
          vec3 keyL3 = normalize(vec3(0.10, -0.60, 0.80));

          float spec1 = pow(max(dot(refl, keyL1), 0.0), 42.0);
          float spec2 = pow(max(dot(refl, keyL2), 0.0), 26.0);
          float spec3 = pow(max(dot(refl, keyL3), 0.0), 20.0);

          // Sharp dark obsidian base with high-contrast glowing bounce reflections from nearby plasma tubes
          float proxCy = exp(-dCy * 4.2);
          float proxEm = exp(-dEm * 4.4);

          vec3 baseGlass = vec3(0.004, 0.007, 0.011);
          col = baseGlass;
          col += vec3(0.03, 0.88, 1.00) * (proxCy * 0.65 + spec1 * 1.75 + fresnel * 0.72);
          col += vec3(0.03, 1.00, 0.62) * (proxEm * 0.58 + spec2 * 1.35 + fresnel * 0.28);
          col += vec3(0.75, 0.97, 1.00) * (spec3 * 0.55);

          // Crisp micro-bevel specular edge lines inside smoked silicon
          float grid = smoothstep(0.965, 0.995, max(abs(sin(sp.x * 18.0)), abs(sin(sp.z * 18.0))));
          col += vec3(0.02, 0.70, 0.90) * grid * 0.14 * (0.3 + proxCy);
        }
      }

      // Composite volumetric neon plasma bloom
      col += glowCyan * 0.62 + glowEmer * 0.48;

      // Smooth vignette fading strictly to pure #000000 on the left text region
      float leftMask = smoothstep(0.32, 0.58, vUv.x);
      col *= leftMask;

      // ACES Filmic tone mapping for blazing neon glass highlights + jet-black shadows
      col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
      col = pow(max(col, 0.0), vec3(0.95));

      // Snap near-black pixels strictly to pure #000000 OLED black
      col = max(col - 0.010, 0.0) / 0.990;

      fragColor = vec4(col, 1.0);
    }
  `;

  function compile(type, src) {
    const s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
      throw new Error(gl.getShaderInfoLog(s));
    }
    return s;
  }

  const prog = gl.createProgram();
  gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
  gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
  gl.linkProgram(prog);
  gl.useProgram(prog);

  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, -1,1, 1,-1, 1,1]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(prog, 'aPos');
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

  gl.viewport(0, 0, canvas.width, canvas.height);
  gl.uniform2f(gl.getUniformLocation(prog, 'uRes'), canvas.width, canvas.height);
  gl.uniform2f(gl.getUniformLocation(prog, 'uCenter'), window.__NEON_CX || 0.74, window.__NEON_CY || 0.50);
  gl.uniform1f(gl.getUniformLocation(prog, 'uScale'), window.__NEON_SCALE || 2.18);
  gl.drawArrays(gl.TRIANGLES, 0, 6);
})();
"""


def build_hero_html(font_uri: str, width: int = 1600, height: int = 520, is_social: bool = False) -> str:
    pad_x = 64 if not is_social else 54
    title_size = 68 if not is_social else 62
    sub_size = 21 if not is_social else 20
    cx = 0.765 if not is_social else 0.77
    cy = 0.49
    scale = 1.56 if not is_social else 1.72
    css = COMMON_CSS.replace("FONT_URI", font_uri)

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
{css}
body {{
  width: {width}px;
  height: {height}px;
  padding: 12px;
  background: #000000;
}}
.frame {{
  position: relative;
  width: 100%;
  height: 100%;
  background: #000000;
  border-radius: 26px;
  border: 1.5px solid rgba(0, 240, 255, 0.34);
  box-shadow:
    inset 0 0 48px rgba(0, 240, 255, 0.08),
    0 0 24px rgba(0, 240, 255, 0.14);
  display: flex;
  align-items: center;
  padding: 0 {pad_x}px;
  overflow: hidden;
}}
canvas#neon-gl {{
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  z-index: 1;
}}
/* Signature high-intensity OLED Neon Left Edge Tube (matches physproof-system & physproof-live) */
.neon-rail {{
  position: absolute;
  left: -1px;
  top: 7%;
  bottom: 7%;
  width: 6px;
  border-radius: 0 8px 8px 0;
  background: linear-gradient(180deg, rgba(0,240,255,0), #00F0FF 20%, #E8FFFF 50%, #00FF9D 80%, rgba(0,255,157,0));
  box-shadow:
    0 0 14px 3px rgba(0, 240, 255, 0.95),
    0 0 42px 12px rgba(0, 240, 255, 0.45),
    0 0 80px 20px rgba(0, 255, 157, 0.22);
  z-index: 4;
}}
.left {{
  position: relative;
  z-index: 3;
  max-width: {880 if not is_social else 740}px;
}}
.eyebrow-row {{
  display: flex;
  align-items: center;
  gap: 18px;
  margin-bottom: 26px;
}}
.icon-box {{
  width: 68px;
  height: 68px;
  border-radius: 17px;
  background: radial-gradient(circle at 50% 50%, rgba(0, 240, 255, 0.20), rgba(0, 0, 0, 0.96) 76%);
  border: 1.8px solid rgba(0, 240, 255, 0.72);
  box-shadow:
    0 0 24px rgba(0, 240, 255, 0.48),
    inset 0 0 18px rgba(0, 240, 255, 0.24);
  display: flex;
  align-items: center;
  justify-content: center;
}}
.eyebrow-text {{
  display: flex;
  flex-direction: column;
  gap: 6px;
}}
.eyebrow-top {{
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 14.5px;
  font-weight: 700;
  letter-spacing: 0.16em;
  color: #F4F4F5;
  text-transform: uppercase;
}}
.dot {{
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #67E8F9;
  box-shadow: 0 0 14px 3px #00F0FF;
}}
.repo-slug {{
  font-size: 16px;
  color: #71717A;
  letter-spacing: 0.03em;
}}
h1 {{
  font-size: {title_size}px;
  font-weight: 800;
  letter-spacing: -0.025em;
  color: #FFFFFF;
  line-height: 1.06;
  margin-bottom: 16px;
  text-shadow: 0 0 36px rgba(0, 240, 255, 0.18);
}}
.subtitle {{
  font-size: {sub_size}px;
  line-height: 1.48;
  color: #B4B8C4;
  max-width: {740 if not is_social else 640}px;
  margin-bottom: 34px;
  font-weight: 400;
}}
.subtitle strong {{
  color: #F4F4F5;
  font-weight: 600;
}}
.pills {{
  display: flex;
  flex-wrap: nowrap;
  gap: 12px;
}}
.pill {{
  padding: 10px 18px;
  border-radius: 999px;
  font-size: 13.8px;
  font-weight: 600;
  background: rgba(12, 16, 22, 0.86);
  border: 1.5px solid #27272A;
  color: #D4D4D8;
  letter-spacing: 0.01em;
  white-space: nowrap;
}}
.pill.primary {{
  background: rgba(0, 240, 255, 0.12);
  border-color: #00F0FF;
  color: #F0FDFF;
  box-shadow:
    0 0 18px rgba(0, 240, 255, 0.45),
    inset 0 0 12px rgba(0, 240, 255, 0.22);
}}
</style>
</head>
<body>
  <div class="frame">
    <canvas id="neon-gl" width="{width * 2}" height="{height * 2}"></canvas>
    <div class="neon-rail"></div>

    <div class="left">
      <div class="eyebrow-row">
        <div class="icon-box">
          <svg width="42" height="42" viewBox="0 0 42 42" fill="none">
            <defs>
              <filter id="ig" x="-40%" y="-40%" width="180%" height="180%">
                <feGaussianBlur stdDeviation="2.2" result="b"/>
                <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
              </filter>
            </defs>
            <g filter="url(#ig)">
              <polygon points="21,4 36,12.5 36,29.5 21,38 6,29.5 6,12.5" stroke="#00F0FF" stroke-width="2.2" fill="none"/>
              <polygon points="21,11 30,16 30,26 21,31 12,26 12,16" stroke="#00FF9D" stroke-width="1.8" fill="rgba(0,240,255,0.12)"/>
              <line x1="21" y1="4" x2="21" y2="11" stroke="#A5F3FC" stroke-width="2"/>
              <line x1="21" y1="31" x2="21" y2="38" stroke="#A5F3FC" stroke-width="2"/>
              <circle cx="21" cy="21" r="3.4" fill="#FFFFFF"/>
            </g>
          </svg>
        </div>
        <div class="eyebrow-text">
          <div class="eyebrow-top mono"><span class="dot"></span>ZERO-OS SYNTHESIS · TRACE2FSM · METAL-SMT</div>
          <div class="repo-slug mono">mischa-thisness / verified-metal</div>
        </div>
      </div>

      <h1>Verified Metal</h1>
      <p class="subtitle">
        Zero-OS formal state-machine synthesis: <strong>10 zero-dep Rust crates</strong>, 392-LoC LRAT checker &amp;
        bare-metal <strong>RV64GC</strong> Stage-0 QEMU boot across <strong>x86_64</strong>, <strong>ARM64</strong> &amp; 100G NICs.
      </p>

      <div class="pills mono">
        <span class="pill primary">v0.3.0 · 392-LoC LRAT</span>
        <span class="pill">10 Zero-Dep Crates</span>
        <span class="pill">4.1 KB RV64GC Stage-0</span>
        <span class="pill">5/5 Mutants Killed</span>
      </div>
    </div>
  </div>
  <script>
    window.__NEON_CX = {cx};
    window.__NEON_CY = {cy};
    window.__NEON_SCALE = {scale};
    {WEBGL_NEON_SHADER_JS}
  </script>
</body>
</html>
"""


def build_architecture_html(font_uri: str) -> str:
    css = COMMON_CSS.replace("FONT_URI", font_uri)
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
{css}
body {{
  width: 1600px;
  height: 1000px;
  padding: 16px;
  background: #000000;
}}
.frame {{
  position: relative;
  width: 100%;
  height: 100%;
  background:
    radial-gradient(circle at 50% 44%, rgba(0, 240, 255, 0.14), rgba(0, 255, 157, 0.04) 45%, rgba(0,0,0,0) 70%),
    radial-gradient(rgba(0,240,255,0.08) 1px, transparent 1px),
    #000000;
  background-size: 100% 100%, 24px 24px, 100% 100%;
  border-radius: 26px;
  border: 1.5px solid rgba(0, 240, 255, 0.42);
  box-shadow: inset 0 0 60px rgba(0, 240, 255, 0.08);
  padding: 32px 44px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}}
.header {{
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  border-bottom: 1px solid rgba(0, 240, 255, 0.2);
  padding-bottom: 16px;
}}
.eyebrow {{
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.16em;
  color: #00F0FF;
  margin-bottom: 6px;
  text-shadow: 0 0 12px rgba(0, 240, 255, 0.7);
}}
.dot {{
  width: 9px; height: 9px; border-radius: 50%;
  background: #67E8F9; box-shadow: 0 0 14px 3px #00F0FF;
}}
.title {{
  font-size: 24px;
  font-weight: 800;
  color: #FFFFFF;
  letter-spacing: -0.02em;
  white-space: nowrap;
}}
.meta {{
  font-size: 13px;
  color: #A5F3FC;
  white-space: nowrap;
}}
.grid {{
  display: grid;
  grid-template-columns: 1fr 76px 1fr 76px 1fr;
  align-items: stretch;
  margin: 18px 0;
  flex: 1;
}}
.col {{
  display: flex;
  flex-direction: column;
  gap: 14px;
}}
.col-hdr {{
  font-size: 12.5px;
  font-weight: 700;
  letter-spacing: 0.14em;
  color: #00FF9D;
  padding-bottom: 8px;
  border-bottom: 1px solid rgba(0, 255, 157, 0.25);
  text-shadow: 0 0 10px rgba(0, 255, 157, 0.45);
}}
.card {{
  background: rgba(5, 9, 14, 0.92);
  border: 1.5px solid rgba(56, 189, 248, 0.26);
  border-radius: 16px;
  padding: 16px 20px;
  flex: 1;
  display: flex;
  flex-direction: column;
}}
.card.neon-cyan {{
  border-color: #00F0FF;
  box-shadow: 0 0 30px rgba(0, 240, 255, 0.22), inset 0 0 20px rgba(0, 240, 255, 0.08);
}}
.card.neon-emerald {{
  border-color: #00FF9D;
  box-shadow: 0 0 30px rgba(0, 255, 157, 0.22), inset 0 0 20px rgba(0, 255, 157, 0.08);
}}
.card-top {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
  gap: 8px;
}}
.card-title {{
  font-size: 18px;
  font-weight: 700;
  color: #FFFFFF;
}}
.tag {{
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 7px;
  background: rgba(0, 240, 255, 0.14);
  border: 1px solid rgba(0, 240, 255, 0.65);
  color: #A5F3FC;
  white-space: nowrap;
  box-shadow: 0 0 12px rgba(0, 240, 255, 0.25);
}}
.tag.emerald {{
  background: rgba(0, 255, 157, 0.14);
  border-color: rgba(0, 255, 157, 0.65);
  color: #A7F3D0;
  box-shadow: 0 0 12px rgba(0, 255, 157, 0.25);
}}
.tag.zinc {{
  background: rgba(24, 24, 27, 0.85);
  border-color: #3F3F46;
  color: #E4E4E7;
}}
code {{
  font-family: 'Google Sans Code', 'Cascadia Code', Consolas, monospace;
  color: #ECFEFF;
  background: rgba(0, 240, 255, 0.1);
  border: 1px solid rgba(0, 240, 255, 0.18);
  padding: 0px 5px;
  border-radius: 4px;
  font-size: 12.2px;
}}
ul {{
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: 7px;
}}
li {{
  font-size: 13.8px;
  line-height: 1.38;
  color: #A1A1AA;
  padding-left: 15px;
  position: relative;
}}
li::before {{
  content: "•";
  position: absolute;
  left: 0;
  color: #00F0FF;
  font-weight: bold;
}}
.card.neon-emerald li::before {{
  color: #00FF9D;
}}
li strong {{
  color: #F4F4F5;
  font-weight: 600;
}}
.connector {{
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 10px;
}}
.arrow-line {{
  width: 52px;
  height: 3px;
  background: linear-gradient(90deg, #00F0FF, #00FF9D);
  position: relative;
  box-shadow: 0 0 16px rgba(0, 240, 255, 0.9);
}}
.arrow-line::after {{
  content: "";
  position: absolute;
  right: -3px;
  top: -5px;
  border-top: 6px solid transparent;
  border-bottom: 6px solid transparent;
  border-left: 9px solid #00FF9D;
}}
.gate-pill {{
  font-size: 11px;
  padding: 5px 8px;
  border-radius: 8px;
  background: rgba(0, 240, 255, 0.08);
  border: 1px solid rgba(0, 240, 255, 0.45);
  color: #ECFEFF;
  text-align: center;
  line-height: 1.25;
}}
.footer-bars {{
  display: flex;
  flex-direction: column;
  gap: 11px;
  padding-top: 14px;
  border-top: 1px solid rgba(0, 240, 255, 0.18);
}}
.flow-strip {{
  display: flex;
  gap: 10px;
  flex-wrap: nowrap;
}}
.strip-box {{
  padding: 8px 14px;
  border-radius: 10px;
  background: #05080C;
  border: 1px solid rgba(0, 240, 255, 0.25);
  font-size: 12.6px;
  color: #A1A1AA;
  white-space: nowrap;
}}
.strip-box strong {{ color: #FFFFFF; }}
.strip-box .arr {{ color: #00F0FF; margin: 0 4px; }}
.bottom-pills {{
  display: flex;
  gap: 10px;
}}
.bpill {{
  padding: 7px 16px;
  border-radius: 999px;
  border: 1px solid rgba(0, 255, 157, 0.35);
  background: rgba(0, 255, 157, 0.06);
  font-size: 12.5px;
  color: #E4E4E7;
}}
</style>
</head>
<body>
  <div class="frame">
    <div class="header">
      <div>
        <div class="eyebrow mono"><span class="dot"></span>ARCHITECTURE &amp; VERIFICATION SIGNAL FLOW</div>
        <div class="title">Verified Metal · Intent → Trace2FSM → metal-smt CEGIS → Bare Silicon</div>
      </div>
      <div class="meta mono">v0.3.0 · 10 Zero-Dep Rust Crates · 392-LoC LRAT · 4,120 B RV64GC Stage-0 QEMU Boot</div>
    </div>

    <div class="grid">
      <div class="col">
        <div class="col-hdr mono">01 INTENT &amp; TRACE2FSM DISCOVERY</div>
        <div class="card">
          <div class="card-top">
            <span class="card-title">Intent-to-Capability (ICC)</span>
            <span class="tag zinc mono">Outside TCB</span>
          </div>
          <ul>
            <li><strong>Goal → Dataflow DAG:</strong> lowers user or infra intent into typed ingress/egress streams</li>
            <li><strong>Least-Privilege Envelope C:</strong> auto-derives exact physical RAM, MMIO, IOMMU &amp; IP bounds</li>
            <li><strong>Default Unmapped:</strong> mic, camera, disk &amp; sibling PCIe devices physically absent from map</li>
          </ul>
        </div>

        <div class="card">
          <div class="card-top">
            <span class="card-title">Hypervisor Trace2FSM</span>
            <span class="tag zinc mono">vm-trace-learn</span>
          </div>
          <ul>
            <li><strong>Stage-2 / EPT Probe:</strong> traps vendor OS MMIO/IRQ/DMA via ARM64 EL2 (<code>m1n1</code>) or x86 EPT</li>
            <li><strong>Symbolic Classifier:</strong> tags <code>W1C_IRQ</code>, <code>STATUS_POLL</code>, <code>DOORBELL</code> &amp; <code>DMA_RING_BASE</code></li>
            <li><strong>Active L* Induction:</strong> emits deterministic Mealy <code>.hcd</code> contracts (<code>vmt-format</code> + Wasm)</li>
          </ul>
        </div>

        <div class="card">
          <div class="card-top">
            <span class="card-title">Top 90% Global Silicon</span>
            <span class="tag zinc mono">.hcd DB</span>
          </div>
          <ul>
            <li><strong>Consumer &amp; Cloud:</strong> Apple <code>M1–M4</code>, Intel/AMD <code>x86_64</code>, Snapdragon <code>Oryon</code>, Graviton</li>
            <li><strong>100G/400G Data Plane:</strong> NVIDIA ConnectX <code>mlx5</code>, Intel <code>E810</code>, Broadcom <code>ONIE</code>, <code>RV64GC</code></li>
          </ul>
        </div>
      </div>

      <div class="connector mono">
        <div class="arrow-line"></div>
        <div class="gate-pill">Formal<br/>Spec Φ + C</div>
      </div>

      <div class="col">
        <div class="col-hdr mono">02 TOTAL IR &amp; CUSTOM METAL-SMT</div>
        <div class="card neon-cyan">
          <div class="card-top">
            <span class="card-title">Total Bounded VM-IR</span>
            <span class="tag mono">Decidable</span>
          </div>
          <ul>
            <li><strong>Zero Dynamic Heap:</strong> static fixed-geometry arenas (<code>0 malloc</code>, <code>0</code> use-after-free)</li>
            <li><strong>Rice's Theorem Bypass:</strong> finite ranking witness &amp; WCET cycle cap on every step δ</li>
            <li><strong>Zero-Copy Fusion:</strong> fuses TLS/QUIC framing, parser &amp; app logic into one flat pass</li>
          </ul>
        </div>

        <div class="card neon-cyan">
          <div class="card-top">
            <span class="card-title">Custom metal-smt Core</span>
            <span class="tag mono">metal-smt</span>
          </div>
          <ul>
            <li><strong>#![no_std] CDCL + 2WL + AIG:</strong> native &amp; Wasm <code>QF_ABV</code> BitVector refutation (<code>vm-isa-rv64</code>)</li>
            <li><strong>CEGIS Repair Loop:</strong> <code>SAT</code> counterexample packets drive cycle-accurate synthesis repair</li>
            <li><strong>Native LRAT Proofs:</strong> independent <code>392 LoC</code> <code>stage0-lrat-check</code> verifies every <code>UNSAT</code></li>
          </ul>
        </div>
      </div>

      <div class="connector mono">
        <div class="arrow-line"></div>
        <div class="gate-pill">UNSAT +<br/>LRAT Cert</div>
      </div>

      <div class="col">
        <div class="col-hdr mono">03 PROOF-CARRYING BARE METAL</div>
        <div class="card neon-emerald">
          <div class="card-top">
            <span class="card-title">.pcbm Verified Bundle</span>
            <span class="tag emerald mono">16–256 KB</span>
          </div>
          <ul>
            <li><strong>Reloc-Free Machine Code:</strong> native <code>x86_64</code>, <code>AArch64</code>, or <code>RV64GC</code> + capability manifest</li>
            <li><strong>Speculation Hardened:</strong> branchless CT selects (<code>cmov</code>/<code>csel</code>) + <code>lfence</code> / <code>csdb; dsb sy</code></li>
            <li><strong>Linear O(N) Certificate:</strong> standalone <code>LRAT</code> proof verified before execution starts</li>
          </ul>
        </div>

        <div class="card neon-emerald">
          <div class="card-top">
            <span class="card-title">Stage-0 Firmware Monitor</span>
            <span class="tag emerald mono">4,120 B · RV64GC</span>
          </div>
          <ul>
            <li><strong>Bare-Metal QEMU CI Boot:</strong> boots <code>vm-stage0</code> ELF at <code>0x8000_0000</code> (<code>STAGE0_LRAT_OK</code>)</li>
            <li><strong>IOMMU &amp; Page Firewalls:</strong> locks Apple <code>DART</code>, ARM <code>SMMUv3</code>, Intel <code>VT-d</code> &amp; <code>EPT</code>/<code>PMP</code></li>
            <li><strong>Zero-OS Execution:</strong> <code>0</code> POSIX syscalls, <code>0</code> heap allocations, <code>0</code> VM/container tax</li>
          </ul>
        </div>
      </div>
    </div>

    <div class="footer-bars mono">
      <div class="flow-strip">
        <div class="strip-box">Intent Goal <span class="arr">→</span> <strong>ICC + Trace2FSM</strong> <span class="arr">→</span> .hcd + Envelope C</div>
        <div class="strip-box">CEGIS Loop <span class="arr">↔</span> <strong>metal-smt (CDCL + LRAT)</strong> <span class="arr">→</span> .pcbm</div>
        <div class="strip-box">Stage-0 Monitor <span class="arr">→</span> <strong>&lt; 5 ms LRAT + IOMMU Lock</strong> <span class="arr">→</span> Bare Metal</div>
      </div>
      <div class="bottom-pills">
        <span class="bpill">AI Strictly Outside TCB</span>
        <span class="bpill">10 Zero-Dep Rust Crates · 3 Wasm Cores</span>
        <span class="bpill">392-LoC LRAT · 4,120 B Stage-0</span>
        <span class="bpill">5/5 Mutants Killed</span>
        <span class="bpill">MIT License</span>
      </div>
    </div>
  </div>
</body>
</html>
"""


def build_stack_collapse_html(font_uri: str) -> str:
    css = COMMON_CSS.replace("FONT_URI", font_uri)
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
{css}
body {{
  width: 1600px;
  height: 840px;
  padding: 16px;
  background: #000000;
}}
.frame {{
  width: 100%;
  height: 100%;
  background:
    radial-gradient(circle at 76% 48%, rgba(0, 255, 157, 0.16), rgba(0, 240, 255, 0.05) 40%, rgba(0,0,0,0) 64%),
    radial-gradient(circle at 24% 48%, rgba(255, 30, 100, 0.14), rgba(0,0,0,0) 56%),
    radial-gradient(rgba(0,240,255,0.06) 1px, transparent 1px),
    #000000;
  background-size: 100% 100%, 100% 100%, 24px 24px, 100% 100%;
  border-radius: 26px;
  border: 1.5px solid rgba(0, 240, 255, 0.40);
  box-shadow: inset 0 0 54px rgba(0, 240, 255, 0.08);
  padding: 36px 48px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}}
.hdr {{
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  border-bottom: 1px solid rgba(0, 240, 255, 0.22);
  padding-bottom: 16px;
}}
.eyebrow {{
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.16em;
  color: #00F0FF;
  margin-bottom: 6px;
  text-shadow: 0 0 12px rgba(0, 240, 255, 0.7);
}}
.title {{
  font-size: 27px;
  font-weight: 800;
  color: #FFFFFF;
}}
.compare {{
  display: grid;
  grid-template-columns: 1fr 224px 1fr;
  gap: 24px;
  align-items: stretch;
  margin: 20px 0;
  flex: 1;
}}
.panel {{
  border-radius: 20px;
  padding: 22px 26px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}}
.panel.legacy {{
  background: rgba(18, 6, 12, 0.90);
  border: 1.5px solid rgba(255, 45, 110, 0.58);
  box-shadow: 0 0 32px rgba(255, 45, 110, 0.16);
}}
.panel.verified {{
  background: rgba(4, 16, 18, 0.92);
  border: 1.5px solid #00FF9D;
  box-shadow: 0 0 38px rgba(0, 255, 157, 0.22), inset 0 0 22px rgba(0, 240, 255, 0.06);
}}
.p-head {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}}
.p-title {{ font-size: 20px; font-weight: 700; color: #FFFFFF; }}
.p-badge {{
  font-size: 12px;
  padding: 4px 10px;
  border-radius: 8px;
  font-weight: 600;
}}
.p-badge.bad {{
  background: rgba(255, 45, 110, 0.16);
  border: 1px solid rgba(255, 45, 110, 0.65);
  color: #FDA4AF;
}}
.p-badge.good {{
  background: rgba(0, 255, 157, 0.16);
  border: 1px solid #00FF9D;
  color: #A7F3D0;
  box-shadow: 0 0 14px rgba(0, 255, 157, 0.3);
}}
.stack-list {{
  display: flex;
  flex-direction: column;
  gap: 7px;
}}
.layer {{
  padding: 9px 14px;
  border-radius: 9px;
  font-size: 13.5px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}}
.layer.bad {{
  background: rgba(255, 45, 110, 0.08);
  border: 1px solid rgba(255, 45, 110, 0.26);
  color: #F4F4F5;
}}
.layer.bad span.sub {{ color: #FB7185; font-size: 12px; }}
.layer.silicon {{
  background: #0B1220;
  border: 1px solid #38BDF8;
  color: #FFFFFF;
  font-weight: 700;
}}
.v-body {{
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  flex: 1;
  gap: 14px;
}}
.collapsed-void {{
  flex: 1;
  border: 1.5px dashed rgba(0, 240, 255, 0.52);
  border-radius: 14px;
  background: rgba(0, 240, 255, 0.04);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 18px;
  gap: 8px;
}}
.void-big {{
  font-size: 22px;
  font-weight: 800;
  color: #00F0FF;
  text-shadow: 0 0 16px rgba(0, 240, 255, 0.65);
}}
.void-sub {{
  font-size: 13.5px;
  color: #C4C9D4;
  max-width: 440px;
  line-height: 1.45;
}}
.v-card {{
  padding: 16px 18px;
  border-radius: 13px;
  background: rgba(0, 255, 157, 0.10);
  border: 1.5px solid #00FF9D;
  box-shadow: 0 0 18px rgba(0, 255, 157, 0.16);
}}
.v-card.cyan {{
  background: rgba(0, 240, 255, 0.10);
  border-color: #00F0FF;
  box-shadow: 0 0 18px rgba(0, 240, 255, 0.18);
}}
.v-card-hdr {{
  display: flex;
  justify-content: space-between;
  font-size: 14.5px;
  font-weight: 700;
  color: #FFFFFF;
  margin-bottom: 5px;
  gap: 10px;
}}
.v-card-desc {{
  font-size: 13px;
  color: #D4D4D8;
  line-height: 1.4;
}}
.mid-bridge {{
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 14px;
  text-align: center;
}}
.metric-pill {{
  width: 100%;
  padding: 13px 12px;
  border-radius: 14px;
  background: #060B10;
  border: 1.5px solid rgba(0, 240, 255, 0.36);
  box-shadow: 0 0 18px rgba(0, 240, 255, 0.10);
}}
.m-num {{
  font-size: 22px;
  font-weight: 800;
  color: #00FF9D;
  text-shadow: 0 0 14px rgba(0, 255, 157, 0.55);
}}
.m-lbl {{
  font-size: 12px;
  color: #B4B8C4;
  margin-top: 3px;
}}
.targets {{
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 14px;
  padding-top: 14px;
  border-top: 1px solid rgba(0, 240, 255, 0.2);
}}
.t-box {{
  background: #06090E;
  border: 1px solid rgba(0, 240, 255, 0.25);
  border-radius: 12px;
  padding: 10px 14px;
}}
.t-title {{ font-size: 13.5px; font-weight: 700; color: #FFFFFF; margin-bottom: 3px; }}
.t-sub {{ font-size: 11.8px; color: #A1A1AA; }}
</style>
</head>
<body>
  <div class="frame">
    <div class="hdr">
      <div>
        <div class="eyebrow mono">● WHOLE-STACK FUSION ON TOP 90% COMMERCIAL SILICON</div>
        <div class="title">The Stack Collapse · 9-Layer Legacy OS Sediment vs. Verified Metal</div>
      </div>
      <div class="mono" style="font-size:14px;color:#A5F3FC;">Modularity in Formal Specs · Zero Runtime Abstraction Tax</div>
    </div>

    <div class="compare">
      <div class="panel legacy">
        <div class="p-head">
          <span class="p-title">Legacy COTS Software Stack</span>
          <span class="p-badge bad mono">~40M+ LoC Unverified TCB</span>
        </div>
        <div class="stack-list mono">
          <div class="layer bad"><span>09 · App UI / Electron / JS / Python</span><span class="sub">GC pauses · JIT CVEs</span></div>
          <div class="layer bad"><span>08 · Language Runtime / V8 / JVM</span><span class="sub">100s MB RAM tax</span></div>
          <div class="layer bad"><span>07 · User Libraries (libc / OpenSSL)</span><span class="sub">Heap parser overflows</span></div>
          <div class="layer bad"><span>06 · Container / Guest Linux VM</span><span class="sub">Duplicate page tables</span></div>
          <div class="layer bad"><span>05 · POSIX Syscall &amp; Socket Layer</span><span class="sub">Ring transitions &amp; copies</span></div>
          <div class="layer bad"><span>04 · Host OS Kernel (30M+ LoC)</span><span class="sub">sk_buff · Netfilter · Sched</span></div>
          <div class="layer bad"><span>03 · Vendor Kernel Drivers</span><span class="sub">Undocumented C blobs</span></div>
          <div class="layer bad"><span>02 · Type-1 Hypervisor / UEFI Runtime</span><span class="sub">VMExit latency</span></div>
          <div class="layer silicon"><span>01 · Commercial Silicon (CPU · NIC · GPU · NVMe)</span><span style="color:#9CA3AF;font-size:12px;">COTS Metal</span></div>
        </div>
      </div>

      <div class="mid-bridge mono">
        <div class="metric-pill">
          <div class="m-num">-99.99%</div>
          <div class="m-lbl">Trusted Computing Base<br/>(40M LoC → &lt; 2.5K LoC)</div>
        </div>
        <div class="metric-pill">
          <div class="m-num">0 Copies</div>
          <div class="m-lbl">NIC / Sensor DMA Ring<br/>Direct to State Machine</div>
        </div>
        <div class="metric-pill">
          <div class="m-num">&lt; 5 ms</div>
          <div class="m-lbl">Linear LRAT Proof Check<br/>&amp; Bare-Metal Hot-Swap</div>
        </div>
        <div class="metric-pill">
          <div class="m-num">100%</div>
          <div class="m-lbl">QF_ABV Bounded Inputs<br/>Mathematically Checked</div>
        </div>
      </div>

      <div class="panel verified">
        <div class="p-head">
          <span class="p-title">Verified Metal Architecture</span>
          <span class="p-badge good mono">16–256 KB .pcbm · Proved</span>
        </div>
        <div class="v-body">
          <div class="collapsed-void">
            <div class="void-big mono">8 RUNTIME LAYERS ELIMINATED</div>
            <div class="void-sub">
              Protocols, parsers, crypto, spatial indexing, and device FSMs fuse at synthesis time
              into a single zero-heap, capability-locked native binary.
            </div>
          </div>

          <div class="v-card cyan">
            <div class="v-card-hdr mono">
              <span>Fused Proof-Carrying State Machine (.pcbm)</span>
              <span style="color:#67E8F9;white-space:nowrap;">AVX-512 · NEON · RVV</span>
            </div>
            <div class="v-card-desc">
              Direct zero-copy access to authorized NIC RX/TX DMA rings &amp; Display/NVMe MMIO;
              proved free of buffer overflows, rogue MMIO pokes, and unbounded loops.
            </div>
          </div>

          <div class="v-card">
            <div class="v-card-hdr mono">
              <span>Stage-0 Resident Monitor (&lt; 2,500 LoC)</span>
              <span style="color:#6EE7B7;white-space:nowrap;">EL2 · VMX · M-Mode</span>
            </div>
            <div class="v-card-desc">
              Verifies LRAT proof certificate prior to boot and locks Apple DART, ARM SMMUv3,
              Intel VT-d / AMD-Vi IOMMU &amp; Stage-2/EPT/PMP silicon firewalls.
            </div>
          </div>

          <div class="layer silicon mono">
            <span>01 · Existing Silicon (x86_64 · ARM64 · RV64GC · NIC)</span>
            <span style="color:#00FF9D;font-size:12px;white-space:nowrap;">100% Line-Rate Metal</span>
          </div>
        </div>
      </div>
    </div>

    <div class="targets mono">
      <div class="t-box">
        <div class="t-title">Apple Silicon (M1–M4)</div>
        <div class="t-sub">bputil + m1n1 EL2 · Apple DART · NEON/SME</div>
      </div>
      <div class="t-box">
        <div class="t-title">Intel &amp; AMD x86_64</div>
        <div class="t-sub">UEFI PK · EPT/NPT + VT-d/AMD-Vi · AVX-512</div>
      </div>
      <div class="t-box">
        <div class="t-title">Snapdragon &amp; Graviton</div>
        <div class="t-sub">AVB/UEFI EL2 · ARM SMMUv3 · GICv3 · SVE2</div>
      </div>
      <div class="t-box">
        <div class="t-title">100G/400G NICs &amp; RV64GC</div>
        <div class="t-sub">ConnectX mlx5 · Intel E810 · ONIE · Locked PMP</div>
      </div>
    </div>
  </div>
</body>
</html>
"""


def render_html_to_png(browser: str, html_content: str, out_path: Path, width: int, height: int, use_webgl: bool = False) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        html_file = Path(tmpdir) / "scene.html"
        raw_png = Path(tmpdir) / "raw.png"
        html_file.write_text(html_content, encoding="utf-8")

        cmd = [
            browser,
            "--headless=new",
            "--hide-scrollbars",
            "--force-device-scale-factor=2",
            f"--window-size={width + 60},{height + 160}",
            f"--screenshot={raw_png}",
        ]
        if use_webgl:
            cmd.extend([
                "--enable-webgl",
                "--ignore-gpu-blocklist",
                "--use-gl=angle",
                "--use-angle=swiftshader",
            ])
        else:
            cmd.append("--disable-gpu")
        cmd.append(html_file.as_uri())

        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        with Image.open(raw_png) as im:
            cropped = im.crop((0, 0, width * 2, height * 2))
            final = cropped.resize((width, height), Image.Resampling.LANCZOS)
            final.save(out_path, format="PNG", optimize=True)
        print(f"Rendered {out_path.relative_to(ROOT)} ({width}x{height}, 2x supersampled)")


def main() -> None:
    browser = find_browser()
    font_path = ROOT / "public" / "fonts" / "google-sans-code-latin.woff2"
    font_uri = font_path.as_uri() if font_path.exists() else ""

    render_html_to_png(browser, build_hero_html(font_uri, 1600, 520, is_social=False), ASSETS_DIR / "hero-banner.png", 1600, 520, use_webgl=True)
    render_html_to_png(browser, build_hero_html(font_uri, 1280, 640, is_social=True), ASSETS_DIR / "social-preview.png", 1280, 640, use_webgl=True)
    render_html_to_png(browser, build_architecture_html(font_uri), ASSETS_DIR / "architecture.png", 1600, 1000, use_webgl=False)
    render_html_to_png(browser, build_stack_collapse_html(font_uri), ASSETS_DIR / "stack-collapse.png", 1600, 840, use_webgl=False)


if __name__ == "__main__":
    main()
