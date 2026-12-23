# ExifTool

## Overview
ExifTool reads metadata embedded inside images, PDFs, audio files, and office documents. In forensics CTFs, flags, GPS coordinates, author names, and hints are often hidden inside metadata tags.

Tap **Pick File** to import a target image, PDF, or document from your phone; PocketSec copies it to an auto-cleaned temporary path under `/work/.ephemeral/`.

## Key Flags
- **`-a` (All Tags):** Shows duplicate tags that ExifTool would otherwise hide.
- **`-s` (Short Tag Names):** Displays compact internal tag names instead of verbose labels.
- **`-j` (JSON Output):** Formats output as structured JSON (conflicts with `-S`).
- **`-S` (Very Short Output):** Compact `key:value` output without column padding (conflicts with `-j`).
- **`-b` (Binary Data):** Outputs raw binary tag contents such as embedded thumbnails.

## Common CTF Scenarios

### 1. Full Metadata Inspection
Matches preset: **Full Metadata Inspection** (`-a -s`)

Lists all tags—including duplicates—with concise tag names.

```sh
exiftool -a -s /work/sample.jpg
```

### 2. JSON Metadata Export
Matches preset: **JSON Metadata Export** (`-a -j`)

Exports metadata as clean JSON for easy scanning or scripting.

```sh
exiftool -a -j /work/sample.jpg
```

## Reading the Output
- **`Comment`:** Frequent hiding place for CTF flags, hints, or encoded strings.
- **`GPS Position`:** Latitude/longitude coordinates showing where an image was taken.
- **`Author`:** Creator metadata useful for OSINT or password list hints.
