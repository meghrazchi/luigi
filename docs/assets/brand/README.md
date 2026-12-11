# Luigi brand assets

[← Documentation](../../README.md) · Decision: [ADR-0014](../../adr/0014-web-ui-stack.md)

| File | Size | Use |
| --- | --- | --- |
| `luigi-logo-1024.png` | 1024 × 1024 | Master copy; desktop app icon source (macOS `.icns`, Windows `.ico`, Linux) |
| `luigi-logo-512.png` | 512 × 512 | Documentation, GitHub avatar, store listings |
| `luigi-logo-256.png` | 256 × 256 | UI splash, setup wizard, about dialog |
| `luigi-logo-128.png` | 128 × 128 | UI header, notifications |
| `luigi-logo-64.png` | 64 × 64 | Small UI placements |
| `luigi-logo-32.png` | 32 × 32 | Favicon for the web dashboard |
| `../luigi-banner.webp` | 1920 × 1080 | README header |

Rules:

- The logo sits on the dark navy background it was designed with. Don't recolor, stretch or crop it.
- Generate the platform icon files from the 1024 px master during the UI and desktop build, not by hand.
- The original artwork is 1920 × 1920. Regenerate the sizes from it, or from the 1024 px master, with `sips -z <size> <size>` on macOS or ImageMagick on Linux.
