[![en](https://img.shields.io/badge/lang-en-blue.svg)](README.md)
[![ru](https://img.shields.io/badge/lang-ru-lightgrey.svg)](README.ru.md)

# File-crypt

Encrypts notes and canvases on disk and decrypts them on the fly while you work.

Protected files are always stored encrypted. Inside Obsidian, they open, edit, and save like normal files, including Canvas. Plaintext is never written to disk.

## How to Use

1. Right-click a file or folder in the file explorer and select **Datasafe: protect**. On first use, you will set a master password.

2. Work as usual. You can lock and unlock using the padlock button at the top of the file explorer or the icon in the status bar.

3. While the vault is locked, protected files cannot be read or modified, and their tabs are closed. Once unlocked, the tabs are restored.

Commands: lock / unlock, lock now, protect / unprotect current file, change password, decrypt all files and remove protection.

Settings: protect entire vault, auto-lock on inactivity, lock when window loses focus, prompt for password on startup, index protected notes.

## How It Works

- Files are encrypted using AES-256-GCM. A random master key is protected by your password (PBKDF2-SHA256, 600,000 iterations).

- Content is compressed before encryption, so encrypted files are usually smaller than the originals.

- The plugin intercepts read and write operations for `.md`, `.canvas`, and `.excalidraw` files in the vault, so Obsidian and other plugins see plaintext while the vault is unlocked.

- Uses only the built-in Web Crypto API, with zero dependencies.

## Important

- A forgotten master password cannot be recovered.

- Obsidian's built-in **File recovery** plugin stores note snapshots in plaintext outside the vault. Disable it if this is a concern.

- When the **Index protected notes** option is enabled, links, tags, and headings of protected notes are stored in Obsidian's local cache (outside the vault). Turn it off to prevent this; doing so will disable backlinks and tag search for these notes.

- Before uninstalling the plugin, run **Decrypt all files and remove protection**, otherwise your files will remain encrypted.

- Tested on desktop (Obsidian 1.15.1). Mobile devices and Obsidian Sync have not been tested.

## Privacy

- No network requests, telemetry, or ads.

- The plugin only reads and writes files inside your vault.

- It overrides the vault's file adapter methods (`read`, `readBinary`, `write`, `append`, `process`) to transparently encrypt and decrypt files. On startup, it also reads `.obsidian/workspace.json` to restore tabs for protected files after unlocking.

## Installation

From the Community Plugins directory or manually: copy `main.js`, `manifest.json`, and `styles.css` from the latest release into `<vault>/.obsidian/plugins/File-crypt/` and enable the plugin.

## Building

```bash
npm install
npm run build