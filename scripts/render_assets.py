#!/usr/bin/env python3
"""
Render 2x Retina #000000 OLED-Neon visual suite for Verified Metal:
  - docs/assets/hero-banner.png    (1600 x 520)
  - docs/assets/architecture.png   (1600 x 980)
  - docs/assets/stack-collapse.png (1600 x 840)
  - docs/assets/social-preview.png (1280 x 640)

Uses headless Chrome/Chromium/Edge + Pillow exact dimension verification.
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
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    background: #000000;
    color: #F4F4F5;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Inter, Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    overflow: hidden;
  }
  .mono {
    font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, 'SF Mono', monospace;
  }
"""

CHIP_SVG = """
<svg viewBox="0 0 560 480" width="560" height="480" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <radialGradient id="ambientGlow" cx="52%" cy="50%" r="50%">
      <stop offset="0%" stop-color="#06B6D4" stop-opacity="0.28"/>
      <stop offset="45%" stop-color="#10B981" stop-opacity="0.11"/>
      <stop offset="100%" stop-color="#000000" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="obsidianBase" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#18222D"/>
      <stop offset="45%" stop-color="#090D12"/>
      <stop offset="100%" stop-color="#030507"/>
    </linearGradient>
    <linearGradient id="glassTop" x1="15%" y1="5%" x2="85%" y2="95%">
      <stop offset="0%" stop-color="#22D3EE" stop-opacity="0.24"/>
      <stop offset="35%" stop-color="#0F172A" stop-opacity="0.82"/>
      <stop offset="75%" stop-color="#05080C" stop-opacity="0.94"/>
      <stop offset="100%" stop-color="#10B981" stop-opacity="0.20"/>
    </linearGradient>
    <linearGradient id="neonCyanEmerald" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#22D3EE"/>
      <stop offset="55%" stop-color="#06B6D4"/>
      <stop offset="100%" stop-color="#10B981"/>
    </linearGradient>
    <linearGradient id="coreGlow" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#67E8F9" stop-opacity="0.95"/>
      <stop offset="50%" stop-color="#06B6D4" stop-opacity="0.75"/>
      <stop offset="100%" stop-color="#059669" stop-opacity="0.85"/>
    </linearGradient>
    <filter id="glowSoft" x="-30%" y="-30%" width="160%" height="160%">
      <feGaussianBlur stdDeviation="6" result="blur"/>
      <feMerge>
        <feMergeNode in="blur"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
    <filter id="glowStrong" x="-50%" y="-50%" width="200%" height="200%">
      <feGaussianBlur stdDeviation="12" result="blur"/>
      <feMerge>
        <feMergeNode in="blur"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>

  <!-- Ambient OLED Halo -->
  <ellipse cx="290" cy="242" rx="255" ry="215" fill="url(#ambientGlow)"/>

  <!-- Isometric Substrate Shadow & Bottom Metal Rim -->
  <polygon points="290,428 496,306 290,184 84,306" fill="#020406" stroke="#0E7490" stroke-width="1" stroke-opacity="0.35"/>
  <polygon points="290,414 496,292 496,306 290,428" fill="#07131A" stroke="#06B6D4" stroke-opacity="0.35" stroke-width="1"/>
  <polygon points="290,414 84,292 84,306 290,428" fill="#050D12" stroke="#10B981" stroke-opacity="0.3" stroke-width="1"/>

  <!-- Outer Interposer Deck -->
  <polygon points="290,414 496,292 290,170 84,292" fill="url(#obsidianBase)" stroke="url(#neonCyanEmerald)" stroke-width="1.6" stroke-opacity="0.7"/>

  <!-- Precision BGA / Optical Edge Pins (Bottom-Left & Bottom-Right flanks) -->
  <g stroke="url(#neonCyanEmerald)" stroke-width="2.2" stroke-linecap="round" opacity="0.85" filter="url(#glowSoft)">
    <line x1="122" y1="318" x2="104" y2="329"/>
    <line x1="142" y1="330" x2="124" y2="341"/>
    <line x1="162" y1="342" x2="144" y2="353"/>
    <line x1="182" y1="354" x2="164" y2="365"/>
    <line x1="202" y1="366" x2="184" y2="377"/>
    <line x1="222" y1="378" x2="204" y2="389"/>
    <line x1="242" y1="390" x2="224" y2="401"/>

    <line x1="458" y1="318" x2="476" y2="329"/>
    <line x1="438" y1="330" x2="456" y2="341"/>
    <line x1="418" y1="342" x2="436" y2="353"/>
    <line x1="398" y1="354" x2="416" y2="365"/>
    <line x1="378" y1="366" x2="396" y2="377"/>
    <line x1="358" y1="378" x2="376" y2="389"/>
    <line x1="338" y1="390" x2="356" y2="401"/>
  </g>
  <!-- Top-Left & Top-Right optical trace leads -->
  <g stroke="#22D3EE" stroke-width="1.6" stroke-linecap="round" opacity="0.55">
    <line x1="130" y1="262" x2="112" y2="251"/>
    <line x1="154" y1="248" x2="136" y2="237"/>
    <line x1="178" y1="234" x2="160" y2="223"/>
    <line x1="202" y1="220" x2="184" y2="209"/>
    <line x1="226" y1="206" x2="208" y2="195"/>

    <line x1="450" y1="262" x2="468" y2="251"/>
    <line x1="426" y1="248" x2="444" y2="237"/>
    <line x1="402" y1="234" x2="420" y2="223"/>
    <line x1="378" y1="220" x2="396" y2="209"/>
    <line x1="354" y1="206" x2="372" y2="195"/>
  </g>

  <!-- Internal Interposer Routing Grid -->
  <g stroke="#06B6D4" stroke-width="1.1" opacity="0.42">
    <polygon points="290,390 468,285 290,180 112,285" fill="none" stroke-dasharray="6 4"/>
    <line x1="196" y1="235" x2="384" y2="346"/>
    <line x1="216" y1="223" x2="404" y2="334"/>
    <line x1="176" y1="247" x2="364" y2="358"/>
    <line x1="384" y1="235" x2="196" y2="346"/>
    <line x1="364" y1="223" x2="176" y2="334"/>
    <line x1="404" y1="247" x2="216" y2="358"/>
  </g>

  <!-- Elevated Smoked-Obsidian Crystal Package (3D extruded walls) -->
  <polygon points="290,362 436,276 436,246 290,332" fill="#0A1924" stroke="#22D3EE" stroke-width="1.2" stroke-opacity="0.65"/>
  <polygon points="290,362 144,276 144,246 290,332" fill="#07131A" stroke="#10B981" stroke-width="1.2" stroke-opacity="0.65"/>
  <polygon points="290,332 436,246 290,160 144,246" fill="url(#glassTop)" stroke="url(#neonCyanEmerald)" stroke-width="2"/>

  <!-- 4 Multi-ISA Sub-Chiplets Visible Inside the Smoked Glass -->
  <!-- North tile -->
  <polygon points="290,228 342,197 290,167 238,197" fill="#061823" stroke="#22D3EE" stroke-width="1.3" opacity="0.92"/>
  <!-- South tile -->
  <polygon points="290,316 342,285 290,255 238,285" fill="#051B18" stroke="#10B981" stroke-width="1.3" opacity="0.92"/>
  <!-- West tile -->
  <polygon points="214,272 266,241 214,211 162,241" fill="#061823" stroke="#06B6D4" stroke-width="1.3" opacity="0.92"/>
  <!-- East tile -->
  <polygon points="366,272 418,241 366,211 314,241" fill="#051B18" stroke="#34D399" stroke-width="1.3" opacity="0.92"/>

  <!-- Glowing Neon Dataflow Conduits Linking the 4 Chiplets through Center Proof Core -->
  <g stroke="#67E8F9" stroke-width="2.4" filter="url(#glowSoft)" opacity="0.95">
    <line x1="290" y1="205" x2="290" y2="278"/>
    <line x1="226" y1="241" x2="354" y2="241"/>
    <line x1="252" y1="220" x2="328" y2="264"/>
    <line x1="328" y1="220" x2="252" y2="264"/>
  </g>

  <!-- Center Stage-0 Proof Crystal Core (3D Beveled Gem) -->
  <polygon points="290,278 338,250 338,232 290,260" fill="#0891B2" fill-opacity="0.55" stroke="#67E8F9" stroke-width="1.3"/>
  <polygon points="290,278 242,250 242,232 290,260" fill="#059669" fill-opacity="0.55" stroke="#34D399" stroke-width="1.3"/>
  <polygon points="290,260 338,232 290,204 242,232" fill="url(#coreGlow)" stroke="#ECFEFF" stroke-width="1.8" filter="url(#glowStrong)"/>

  <!-- Inner Core Optical Waveguide Tube -->
  <line x1="268" y1="224" x2="312" y2="248" stroke="#FFFFFF" stroke-width="4.5" stroke-linecap="round" filter="url(#glowSoft)"/>
  <line x1="268" y1="224" x2="312" y2="248" stroke="#A5F3FC" stroke-width="2" stroke-linecap="round"/>

  <!-- Specular Glass Highlights on Top Crystal Surface -->
  <polyline points="154,246 290,166 426,246" fill="none" stroke="#E0F2FE" stroke-opacity="0.45" stroke-width="1.2"/>
  <line x1="190" y1="226" x2="250" y2="191" stroke="#FFFFFF" stroke-opacity="0.35" stroke-width="2" stroke-linecap="round"/>
</svg>
"""


def build_hero_html(width: int = 1600, height: int = 520, is_social: bool = False) -> str:
    pad_x = 58 if not is_social else 50
    title_size = 64 if not is_social else 58
    sub_size = 21 if not is_social else 20
    chip_right = 18 if not is_social else -24
    chip_scale = 1.24 if not is_social else 1.05

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
{COMMON_CSS}
body {{
  width: {width}px;
  height: {height}px;
  padding: 14px;
  background: #000000;
}}
.frame {{
  position: relative;
  width: 100%;
  height: 100%;
  background:
    radial-gradient(circle at 78% 50%, rgba(6, 182, 212, 0.14), rgba(16, 185, 129, 0.05) 38%, rgba(0,0,0,0) 68%),
    radial-gradient(rgba(255,255,255,0.05) 1px, transparent 1px),
    #000000;
  background-size: 100% 100%, 24px 24px, 100% 100%;
  border-radius: 26px;
  border: 1.5px solid rgba(34, 211, 238, 0.28);
  box-shadow: inset 0 0 40px rgba(6, 182, 212, 0.06);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 {pad_x}px;
  overflow: hidden;
}}
/* Signature OLED Neon Left Edge Bar */
.neon-rail {{
  position: absolute;
  left: 0;
  top: 14%;
  bottom: 14%;
  width: 5px;
  border-radius: 0 6px 6px 0;
  background: linear-gradient(180deg, rgba(6,182,212,0), #22D3EE 35%, #10B981 70%, rgba(16,185,129,0));
  box-shadow: 0 0 22px 4px rgba(34, 211, 238, 0.65);
}}
.left {{
  position: relative;
  z-index: 3;
  max-width: {980 if not is_social else 760}px;
}}
.eyebrow-row {{
  display: flex;
  align-items: center;
  gap: 18px;
  margin-bottom: 24px;
}}
.icon-box {{
  width: 66px;
  height: 66px;
  border-radius: 17px;
  background: linear-gradient(145deg, rgba(6,182,212,0.16), rgba(0,0,0,0.95));
  border: 1.5px solid rgba(34, 211, 238, 0.45);
  box-shadow: 0 0 24px rgba(6, 182, 212, 0.25);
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
  font-size: 15px;
  font-weight: 700;
  letter-spacing: 0.16em;
  color: #E4E4E7;
  text-transform: uppercase;
}}
.dot {{
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #22D3EE;
  box-shadow: 0 0 12px #22D3EE;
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
  line-height: 1.08;
  margin-bottom: 16px;
}}
.subtitle {{
  font-size: {sub_size}px;
  line-height: 1.48;
  color: #A1A1AA;
  max-width: {820 if not is_social else 690}px;
  margin-bottom: 32px;
  font-weight: 400;
}}
.subtitle strong {{
  color: #E4E4E7;
  font-weight: 600;
}}
.pills {{
  display: flex;
  flex-wrap: nowrap;
  gap: 10px;
}}
.pill {{
  padding: 9px 17px;
  border-radius: 999px;
  font-size: 13.5px;
  font-weight: 600;
  background: rgba(24, 24, 27, 0.78);
  border: 1.5px solid #27272A;
  color: #D4D4D8;
  letter-spacing: 0.01em;
  white-space: nowrap;
}}
.pill.primary {{
  background: rgba(6, 182, 212, 0.12);
  border-color: #22D3EE;
  color: #ECFEFF;
  box-shadow: 0 0 18px rgba(6, 182, 212, 0.25);
}}
.right-art {{
  position: absolute;
  right: {chip_right}px;
  top: 44%;
  transform: translateY(-50%) scale({chip_scale});
  z-index: 2;
}}
</style>
</head>
<body>
  <div class="frame">
    <div class="neon-rail"></div>
    <div class="left">
      <div class="eyebrow-row">
        <div class="icon-box">
          <svg width="38" height="38" viewBox="0 0 40 40" fill="none">
            <polygon points="20,4 35,13 20,22 5,13" stroke="#22D3EE" stroke-width="2.2" fill="rgba(34,211,238,0.15)"/>
            <polygon points="20,22 35,13 35,27 20,36" stroke="#06B6D4" stroke-width="2.2" fill="rgba(6,182,212,0.12)"/>
            <polygon points="20,22 5,13 5,27 20,36" stroke="#10B981" stroke-width="2.2" fill="rgba(16,185,129,0.15)"/>
            <circle cx="20" cy="21" r="3.2" fill="#ECFEFF"/>
          </svg>
        </div>
        <div class="eyebrow-text">
          <div class="eyebrow-top mono"><span class="dot"></span>ZERO-OS SYNTHESIS · TRACE2FSM · PROOF-CARRYING METAL</div>
          <div class="repo-slug mono">mischa-thisness / verified-metal</div>
        </div>
      </div>

      <h1>Verified Metal</h1>
      <p class="subtitle">
        Intent-to-bare-metal formal state-machine synthesis across existing
        <strong>x86_64</strong>, <strong>ARM64</strong> (Apple Silicon &amp; Snapdragon),
        <strong>RV64GC</strong> &amp; line-rate NIC silicon.
      </p>

      <div class="pills mono">
        <span class="pill primary">Zero-OS · &lt; 5 ms PCC Swap</span>
        <span class="pill">x86_64 · ARM64 · RV64GC</span>
        <span class="pill">Stage-2 Trace2FSM</span>
        <span class="pill">QF_ABV · 5/5 Mutants</span>
      </div>
    </div>

    <div class="right-art">
      {CHIP_SVG}
    </div>
  </div>
</body>
</html>
"""


def build_architecture_html() -> str:
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
{COMMON_CSS}
body {{
  width: 1600px;
  height: 1000px;
  padding: 16px;
  background: #000000;
}}
.frame {{
  width: 100%;
  height: 100%;
  background:
    radial-gradient(circle at 50% 42%, rgba(6, 182, 212, 0.09), rgba(0,0,0,0) 62%),
    radial-gradient(rgba(255,255,255,0.045) 1px, transparent 1px),
    #000000;
  background-size: 100% 100%, 24px 24px, 100% 100%;
  border-radius: 26px;
  border: 1.5px solid rgba(34, 211, 238, 0.26);
  padding: 32px 44px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}}
.header {{
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  border-bottom: 1px solid #18181B;
  padding-bottom: 16px;
}}
.eyebrow {{
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.16em;
  color: #22D3EE;
  margin-bottom: 6px;
}}
.dot {{
  width: 9px; height: 9px; border-radius: 50%;
  background: #22D3EE; box-shadow: 0 0 10px #22D3EE;
}}
.title {{
  font-size: 27px;
  font-weight: 800;
  color: #FFFFFF;
  letter-spacing: -0.02em;
  white-space: nowrap;
}}
.meta {{
  font-size: 13.5px;
  color: #A1A1AA;
  white-space: nowrap;
}}
.grid {{
  display: grid;
  grid-template-columns: 1fr 74px 1fr 74px 1fr;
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
  color: #34D399;
  padding-bottom: 8px;
  border-bottom: 1px solid #1F2937;
}}
.card {{
  background: rgba(9, 13, 18, 0.88);
  border: 1.5px solid #1E293B;
  border-radius: 16px;
  padding: 16px 20px;
  flex: 1;
  display: flex;
  flex-direction: column;
  justify-content: flex-start;
}}
.card.neon-cyan {{
  border-color: rgba(34, 211, 238, 0.55);
  box-shadow: 0 0 26px rgba(6, 182, 212, 0.12), inset 0 0 16px rgba(6, 182, 212, 0.05);
}}
.card.neon-emerald {{
  border-color: rgba(16, 185, 129, 0.58);
  box-shadow: 0 0 26px rgba(16, 185, 129, 0.13), inset 0 0 16px rgba(16, 185, 129, 0.05);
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
  background: rgba(34, 211, 238, 0.12);
  border: 1px solid rgba(34, 211, 238, 0.35);
  color: #67E8F9;
  white-space: nowrap;
}}
.tag.emerald {{
  background: rgba(16, 185, 129, 0.13);
  border-color: rgba(16, 185, 129, 0.4);
  color: #6EE7B7;
}}
.tag.zinc {{
  background: rgba(39, 39, 42, 0.7);
  border-color: #3F3F46;
  color: #D4D4D8;
}}
code {{
  font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, monospace;
  color: #E4E4E7;
  background: rgba(255,255,255,0.06);
  padding: 1px 5px;
  border-radius: 4px;
  font-size: 12.5px;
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
  color: #22D3EE;
  font-weight: bold;
}}
.card.neon-emerald li::before {{
  color: #10B981;
}}
li strong {{
  color: #E4E4E7;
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
  width: 50px;
  height: 2px;
  background: linear-gradient(90deg, #06B6D4, #10B981);
  position: relative;
  box-shadow: 0 0 10px rgba(34, 211, 238, 0.65);
}}
.arrow-line::after {{
  content: "";
  position: absolute;
  right: -2px;
  top: -4px;
  border-top: 5px solid transparent;
  border-bottom: 5px solid transparent;
  border-left: 8px solid #10B981;
}}
.gate-pill {{
  font-size: 11px;
  padding: 5px 8px;
  border-radius: 8px;
  background: #090D12;
  border: 1px solid #27272A;
  color: #E4E4E7;
  text-align: center;
  line-height: 1.25;
}}
.footer-bars {{
  display: flex;
  flex-direction: column;
  gap: 11px;
  padding-top: 14px;
  border-top: 1px solid #18181B;
}}
.flow-strip {{
  display: flex;
  gap: 10px;
  flex-wrap: nowrap;
}}
.strip-box {{
  padding: 8px 14px;
  border-radius: 10px;
  background: #09090B;
  border: 1px solid #27272A;
  font-size: 12.8px;
  color: #A1A1AA;
  white-space: nowrap;
}}
.strip-box strong {{ color: #FFFFFF; }}
.strip-box .arr {{ color: #22D3EE; margin: 0 4px; }}
.bottom-pills {{
  display: flex;
  gap: 10px;
}}
.bpill {{
  padding: 7px 16px;
  border-radius: 999px;
  border: 1px solid #27272A;
  background: rgba(24,24,27,0.6);
  font-size: 12.5px;
  color: #D4D4D8;
}}
</style>
</head>
<body>
  <div class="frame">
    <div class="header">
      <div>
        <div class="eyebrow mono"><span class="dot"></span>ARCHITECTURE &amp; VERIFICATION SIGNAL FLOW</div>
        <div class="title">Verified Metal · Intent → Trace2FSM → CEGIS → Bare-Metal Silicon</div>
      </div>
      <div class="meta mono">x86_64 · AArch64 · RV64GC · QF_ABV SMT · &lt; 2,500 LoC Stage-0 TCB</div>
    </div>

    <div class="grid">
      <!-- COL 1 -->
      <div class="col">
        <div class="col-hdr mono">01 INTENT &amp; HARDWARE DISCOVERY</div>
        <div class="card">
          <div class="card-top">
            <span class="card-title">Intent-to-Capability (ICC)</span>
            <span class="tag zinc mono">Outside TCB</span>
          </div>
          <ul>
            <li><strong>Goal → Dataflow DAG:</strong> lowers natural-language or operator policy into typed ingress/egress streams</li>
            <li><strong>Least-Privilege Envelope C:</strong> auto-derives exact physical RAM, MMIO, IOMMU &amp; IP bounds</li>
            <li><strong>Default Unmapped:</strong> mic, camera, disk &amp; sibling PCIe devices physically absent from address map</li>
          </ul>
        </div>

        <div class="card">
          <div class="card-top">
            <span class="card-title">Hypervisor Trace2FSM</span>
            <span class="tag zinc mono">Stage-2 / EPT</span>
          </div>
          <ul>
            <li><strong>Undocumented Silicon Probe:</strong> traps vendor OS MMIO reads/writes/IRQs via ARM64 EL2 (<code>m1n1</code>) or x86 EPT/NPT</li>
            <li><strong>Symbolic Classifier:</strong> tags W1C IRQ masks, busy-wait polls, doorbells &amp; DMA ring pointers</li>
            <li><strong>Active L* Induction:</strong> emits deterministic Mealy <code>.hcd</code> peripheral contracts validated on silicon</li>
          </ul>
        </div>

        <div class="card">
          <div class="card-top">
            <span class="card-title">Multi-Target Hardware DB</span>
            <span class="tag zinc mono">.hcd Contracts</span>
          </div>
          <ul>
            <li><strong>Consumer SoCs:</strong> Apple Silicon (M1–M4 <code>DCP</code>/<code>ANS</code>/<code>DART</code>), Snapdragon (<code>SMMUv3</code>/Oryon)</li>
            <li><strong>Commercial &amp; Line-Rate:</strong> Intel/AMD <code>VT-d</code>/<code>AMD-Vi</code>, NVMe, VirtIO &amp; 100G/400G ConnectX/E810 rings</li>
          </ul>
        </div>
      </div>

      <!-- CONNECTOR 1 -->
      <div class="connector mono">
        <div class="arrow-line"></div>
        <div class="gate-pill">Formal<br/>Spec Φ + C</div>
      </div>

      <!-- COL 2 -->
      <div class="col">
        <div class="col-hdr mono">02 TOTAL IR &amp; CEGIS SUPEROPTIMIZER</div>
        <div class="card neon-cyan">
          <div class="card-top">
            <span class="card-title">Total Bounded VM-IR</span>
            <span class="tag mono">Decidable</span>
          </div>
          <ul>
            <li><strong>Zero Dynamic Heap:</strong> static fixed-geometry arenas (<code>0 malloc/free</code>, <code>0</code> use-after-free)</li>
            <li><strong>Rice's Theorem Bypass:</strong> every transition δ carries a finite ranking witness &amp; WCET cycle cap</li>
            <li><strong>Zero-Copy Fusion:</strong> fuses NIC TLS/QUIC framing, parser &amp; application logic into one flat pass</li>
          </ul>
        </div>

        <div class="card neon-cyan">
          <div class="card-top">
            <span class="card-title">QF_ABV Symbolic Refutation</span>
            <span class="tag mono">Bitwuzla / Z3</span>
          </div>
          <ul>
            <li><strong>All 2^N Inputs Checked:</strong> exact 64-bit BitVector + Array memory/MMIO operational ISA semantics</li>
            <li><strong>CEGIS Repair Loop:</strong> <code>SAT</code> counterexamples execute in cycle-accurate trace harness to repair synthesis</li>
            <li><strong>Microarch Superopt:</strong> cycle-optimal <code>AVX-512</code>, ARM <code>NEON</code>/<code>SVE2</code> &amp; <code>RVV</code> with <code>ConstTime</code> guards</li>
          </ul>
        </div>
      </div>

      <!-- CONNECTOR 2 -->
      <div class="connector mono">
        <div class="arrow-line"></div>
        <div class="gate-pill">UNSAT +<br/>LRAT Proof</div>
      </div>

      <!-- COL 3 -->
      <div class="col">
        <div class="col-hdr mono">03 PROOF-CARRYING BARE METAL</div>
        <div class="card neon-emerald">
          <div class="card-top">
            <span class="card-title">.pcbm Verified Bundle</span>
            <span class="tag emerald mono">16–256 KB</span>
          </div>
          <ul>
            <li><strong>Reloc-Free Machine Code:</strong> native <code>x86_64</code>, <code>AArch64</code>, or <code>RV64GC</code> binary + capability manifest</li>
            <li><strong>Speculation Hardened:</strong> branchless CT selects (<code>cmov</code>/<code>csel</code>) + <code>lfence</code> / <code>csdb; dsb sy</code> fences</li>
            <li><strong>Proof Certificate:</strong> standalone <code>Alethe</code>/<code>LRAT</code>/Lean proof checked in linear O(N) time</li>
          </ul>
        </div>

        <div class="card neon-emerald">
          <div class="card-top">
            <span class="card-title">Stage-0 Firmware Monitor</span>
            <span class="tag emerald mono">&lt; 2.5K LoC TCB</span>
          </div>
          <ul>
            <li><strong>&lt; 5 ms Proof Admission:</strong> rejects any tampered or unproved binary before 1 instruction executes</li>
            <li><strong>IOMMU &amp; Page Firewalls:</strong> locks Apple <code>DART</code>, ARM <code>SMMUv3</code>, Intel <code>VT-d</code> &amp; <code>EPT</code>/<code>Stage-2</code>/<code>PMP</code></li>
            <li><strong>Zero-OS Execution:</strong> <code>0</code> POSIX syscalls, <code>0</code> <code>sk_buff</code> copies, <code>0</code> container/VM tax on bare silicon</li>
          </ul>
        </div>
      </div>
    </div>

    <div class="footer-bars mono">
      <div class="flow-strip">
        <div class="strip-box">Intent Goal <span class="arr">→</span> <strong>ICC + Trace2FSM</strong> <span class="arr">→</span> Capability Spec</div>
        <div class="strip-box">Neural Synthesis <span class="arr">↔</span> <strong>QF_ABV CEGIS + QEMU Twin</strong> <span class="arr">→</span> .pcbm</div>
        <div class="strip-box">Stage-0 Monitor <span class="arr">→</span> <strong>&lt; 5 ms Proof Check + IOMMU Lock</strong> <span class="arr">→</span> Bare Silicon</div>
      </div>
      <div class="bottom-pills">
        <span class="bpill">AI Strictly Outside TCB</span>
        <span class="bpill">Total Bounded Decidability</span>
        <span class="bpill">DART · SMMUv3 · VT-d · PMP Enforced</span>
        <span class="bpill">5/5 Adversarial Mutants Killed</span>
        <span class="bpill">MIT License</span>
      </div>
    </div>
  </div>
</body>
</html>
"""


def build_stack_collapse_html() -> str:
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
{COMMON_CSS}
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
    radial-gradient(circle at 75% 48%, rgba(16, 185, 129, 0.11), rgba(0,0,0,0) 58%),
    radial-gradient(circle at 24% 48%, rgba(244, 63, 94, 0.08), rgba(0,0,0,0) 55%),
    radial-gradient(rgba(255,255,255,0.04) 1px, transparent 1px),
    #000000;
  background-size: 100% 100%, 100% 100%, 24px 24px, 100% 100%;
  border-radius: 26px;
  border: 1.5px solid rgba(34, 211, 238, 0.25);
  padding: 38px 48px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}}
.hdr {{
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  border-bottom: 1px solid #18181B;
  padding-bottom: 18px;
}}
.eyebrow {{
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.16em;
  color: #22D3EE;
  margin-bottom: 6px;
}}
.title {{
  font-size: 30px;
  font-weight: 800;
  color: #FFFFFF;
}}
.compare {{
  display: grid;
  grid-template-columns: 1fr 220px 1fr;
  gap: 24px;
  align-items: stretch;
  margin: 22px 0;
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
  background: rgba(18, 10, 14, 0.85);
  border: 1.5px solid rgba(244, 63, 94, 0.38);
}}
.panel.verified {{
  background: rgba(7, 18, 20, 0.9);
  border: 1.5px solid rgba(16, 185, 129, 0.55);
  box-shadow: 0 0 32px rgba(16, 185, 129, 0.12);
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
  background: rgba(244, 63, 94, 0.15);
  border: 1px solid rgba(244, 63, 94, 0.4);
  color: #FDA4AF;
}}
.p-badge.good {{
  background: rgba(16, 185, 129, 0.16);
  border: 1px solid rgba(16, 185, 129, 0.45);
  color: #6EE7B7;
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
  background: rgba(244, 63, 94, 0.07);
  border: 1px solid rgba(244, 63, 94, 0.22);
  color: #E4E4E7;
}}
.layer.bad span.sub {{ color: #FDA4AF; font-size: 12px; }}
.layer.silicon {{
  background: #111827;
  border: 1px solid #374151;
  color: #F3F4F6;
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
  border: 1.5px dashed rgba(34, 211, 238, 0.28);
  border-radius: 14px;
  background: rgba(6, 182, 212, 0.03);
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
  color: #22D3EE;
}}
.void-sub {{
  font-size: 13.5px;
  color: #A1A1AA;
  max-width: 440px;
  line-height: 1.45;
}}
.v-card {{
  padding: 16px 18px;
  border-radius: 13px;
  background: rgba(16, 185, 129, 0.11);
  border: 1.5px solid rgba(16, 185, 129, 0.5);
}}
.v-card.cyan {{
  background: rgba(6, 182, 212, 0.11);
  border-color: rgba(34, 211, 238, 0.5);
}}
.v-card-hdr {{
  display: flex;
  justify-content: space-between;
  font-size: 15px;
  font-weight: 700;
  color: #FFFFFF;
  margin-bottom: 5px;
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
  background: #090D12;
  border: 1px solid #1E293B;
}}
.m-num {{
  font-size: 22px;
  font-weight: 800;
  color: #34D399;
}}
.m-lbl {{
  font-size: 12px;
  color: #A1A1AA;
  margin-top: 3px;
}}
.targets {{
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 14px;
  padding-top: 14px;
  border-top: 1px solid #18181B;
}}
.t-box {{
  background: #09090B;
  border: 1px solid #27272A;
  border-radius: 12px;
  padding: 10px 14px;
}}
.t-title {{ font-size: 13.5px; font-weight: 700; color: #FFFFFF; margin-bottom: 3px; }}
.t-sub {{ font-size: 12px; color: #A1A1AA; }}
</style>
</head>
<body>
  <div class="frame">
    <div class="hdr">
      <div>
        <div class="eyebrow mono">● WHOLE-STACK FUSION ON EXISTING COMMERCIAL SILICON</div>
        <div class="title">The Stack Collapse · 9-Layer Legacy OS Sediment vs. Verified Metal</div>
      </div>
      <div class="mono" style="font-size:14px;color:#A1A1AA;">Modularity in Formal Specs · Zero Runtime Abstraction Tax</div>
    </div>

    <div class="compare">
      <!-- LEFT: LEGACY -->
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
          <div class="layer bad"><span>04 · Host OS Kernel (30M+ LoC)</span><span class="sub">sk_buff · Netfilter · Scheduler</span></div>
          <div class="layer bad"><span>03 · Vendor Kernel Drivers</span><span class="sub">Undocumented C blobs</span></div>
          <div class="layer bad"><span>02 · Type-1 Hypervisor / UEFI Runtime</span><span class="sub">VMExit latency</span></div>
          <div class="layer silicon"><span>01 · Commercial Silicon (CPU · NIC · GPU · NVMe)</span><span style="color:#9CA3AF;font-size:12px;">COTS Metal</span></div>
        </div>
      </div>

      <!-- CENTER METRICS -->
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
          <div class="m-lbl">Linear-Time Proof Check<br/>&amp; Bare-Metal Hot-Swap</div>
        </div>
        <div class="metric-pill">
          <div class="m-num">100%</div>
          <div class="m-lbl">QF_ABV Bounded Inputs<br/>Mathematically Checked</div>
        </div>
      </div>

      <!-- RIGHT: VERIFIED METAL -->
      <div class="panel verified">
        <div class="p-head">
          <span class="p-title">Verified Metal Architecture</span>
          <span class="p-badge good mono">16–256 KB .pcbm · Proved Safe</span>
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
              Verifies LRAT/Alethe proof certificate prior to boot and locks Apple DART,
              ARM SMMUv3, Intel VT-d IOMMU &amp; Stage-2/EPT/PMP silicon firewalls.
            </div>
          </div>

          <div class="layer silicon mono">
            <span>01 · Commercial Silicon (CPU · NIC · GPU · NVMe)</span>
            <span style="color:#34D399;font-size:12px;white-space:nowrap;">100% Line-Rate Metal</span>
          </div>
        </div>
      </div>
    </div>

    <div class="targets mono">
      <div class="t-box">
        <div class="t-title">Apple Silicon (M1–M4)</div>
        <div class="t-sub">bputil + m1n1 EL2 · Apple DART IOMMU · NEON</div>
      </div>
      <div class="t-box">
        <div class="t-title">Intel &amp; AMD x86_64</div>
        <div class="t-sub">Owner UEFI PK · EPT/NPT + VT-d/AMD-Vi · AVX-512</div>
      </div>
      <div class="t-box">
        <div class="t-title">Snapdragon &amp; ARM64 Edge</div>
        <div class="t-sub">AVB Custom Key / EL2 · ARM SMMUv3 · SVE2/NEON</div>
      </div>
      <div class="t-box">
        <div class="t-title">RV64GC &amp; 100G/400G NICs</div>
        <div class="t-sub">Locked NAPOT PMP · ConnectX/E810 Zero-Copy Rings</div>
      </div>
    </div>
  </div>
</body>
</html>
"""


def render_html_to_png(browser: str, html_content: str, out_path: Path, width: int, height: int) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        html_file = Path(tmpdir) / "scene.html"
        raw_png = Path(tmpdir) / "raw.png"
        html_file.write_text(html_content, encoding="utf-8")

        # Render at 1x CSS pixels equal to target dimensions, or 2x scale then downsample/exact crop
        # Using --force-device-scale-factor=1 with exact 1600px layout + extra bottom buffer avoids Windows headless titlebar clipping,
        # OR --force-device-scale-factor=2 on 1600px -> 3200px supersampled down to 1600px Lanczos for razor-sharp 2x anti-aliasing!
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--force-device-scale-factor=2",
            f"--window-size={width + 60},{height + 160}",
            f"--screenshot={raw_png}",
            html_file.as_uri(),
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        with Image.open(raw_png) as im:
            # Crop top (width*2, height*2) and Lanczos-downsample to exact (width, height) for ultra-crisp supersampled output
            cropped = im.crop((0, 0, width * 2, height * 2))
            final = cropped.resize((width, height), Image.Resampling.LANCZOS)
            final.save(out_path, format="PNG", optimize=True)
        print(f"Rendered {out_path.relative_to(ROOT)} ({width}x{height}, 2x supersampled)")


def main() -> None:
    browser = find_browser()
    render_html_to_png(browser, build_hero_html(1600, 520, is_social=False), ASSETS_DIR / "hero-banner.png", 1600, 520)
    render_html_to_png(browser, build_architecture_html(), ASSETS_DIR / "architecture.png", 1600, 1000)
    render_html_to_png(browser, build_stack_collapse_html(), ASSETS_DIR / "stack-collapse.png", 1600, 840)
    render_html_to_png(browser, build_hero_html(1280, 640, is_social=True), ASSETS_DIR / "social-preview.png", 1280, 640)


if __name__ == "__main__":
    main()
