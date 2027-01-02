# Binary Shark 🦈

A fast, lightweight, native desktop **PE/ELF disassembler**, **CFG viewer**, and **MDEC decompiler** written entirely in C on top of the SNNET immediate-mode GUI toolkit.

> **Lite Preview Edition:** The currently available release is a lightweight evaluation build designed for testing, exploration, and community feedback while full-featured development continues.

---

## Download

Pre-built binaries for **Windows (x64)** and **Linux (x86_64 X11)** are available on the **[Releases Page](https://github.com/reynaksr123/binary-shark/releases)**.

| Platform | Archive | SHA-256 Checksum |
| :--- | :--- | :--- |
| **Linux (x86_64)** | `BinaryShark-v0.1.0-lite-linux-x86_64.tar.gz` | `046bd87171de16eeff9655f3ecff563b7339880bdde99d0a7943b79ac6fb52c0` |
| **Windows (x64)** | `BinaryShark-v0.1.0-lite-win64.zip` | `a86021a4efb2472e86c35121c8b9b943c19edce863878e155f5095c3d9b96bb8` |

---

## Quick Start

```sh
# Windows
binashark.exe path\(\to\target.\)exe

# Linux (requires X11)
chmod +x binashark
./binashark path/to/target
```

---

## Core Features

* **Virtualized Disassembly Listing** — Smoothly handles 300k+ instructions with address, machine bytes, operand coloring, section headers, and a branch/reference arrows gutter (forward/back edges and destination highlighting).
* **Control-Flow Graph (CFG) View** — Interactive BFS-layered function graphs with orthogonal edges and click-to-jump navigation.
* **MDEC Decompiler View** — Generates readable **Pseudo C**, **Typed C**, and **SSA IR** for x86 / x86-64 targets with inline search highlighting and address jumping.
* **Overview & Security Hardening Audit** — Displays target metrics, proportional section maps, embedded PE icons, and automatic mitigation scoring (ASLR, NX, stack canary, RELRO/BIND_NOW, CFG, CET/BTI, SafeSEH, GS, Authenticode, entropy, and packer hints).
* **Interactive Navigation & Annotations** — Inline comments (`;`), symbol/location renaming (`N`), session bookmarks (`Ctrl+B`), command palette (`Ctrl+Shift+P`), function/section quick pickers, live search (`Ctrl+F`), and hex dump synchronized with the cursor.
* **Custom Project Format (`.bbl`)** — Saves target fingerprint, cursor state, layout, navigation history, graph state, and annotations alongside the binary (`Ctrl+S`).
* **Zero Bloat & Idle-Friendly** — Built with zero per-frame heap allocation and dirty-region rendering (native Win32 and X11), using near-zero CPU when idle.

---

## Keyboard Shortcuts

| Key | Action |
| :--- | :--- |
| `Ctrl+O` | Open executable or `.bbl` project |
| `Ctrl+S` | Save `.bbl` project database |
| `Enter` / `Space` | Follow branch target / jump to function |
| `Backspace` / `Alt+Left` | Go back in navigation history |
| `Ctrl+G` | Focus Goto box (address or symbol) |
| `Ctrl+F` | Focus Find box (`Enter` next, `Shift+Enter` prev) |
| `Ctrl+P` | Function quick picker |
| `Ctrl+Shift+G` | Section quick picker |
| `Ctrl+Shift+P` | Command palette |
| `;` | Add / edit comment at cursor |
| `N` | Rename location / function at cursor |
| `Ctrl+B` / `Ctrl+Shift+B` | Toggle bookmark / Bookmark manager |
| `Ctrl+1..9` | Switch tabs (Disasm, Graph, Hex, Functions, Strings, Symbols, Segments, Overview, Security) |
| `Ctrl+0` / `F10` | Switch to MDEC Decompiler tab |
| `F12` | Open full keyboard shortcut cheat sheet |

---

## Support the Project

If you find **Binary Shark** useful for reverse engineering, security research, or learning, consider supporting continued development via **[GitHub Sponsors](https://github.com)**.
