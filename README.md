# Kerbeors Share

Browser-to-browser file sharing. There's no backend to run, nothing to install, and files are never uploaded.
It works in current Chrome, Edge, Firefox and Safari on Windows, macOS, Linux, Android and iPhone/iPad.

## How it works

1. **Sender** opens the page and adds files. The page shows a link and a QR code.
2. **Receiver** opens the link, checks that the **security code** matches the sender's screen, and taps **Download**.
3. Files go directly between the two browsers over WebRTC, in 63 KB encrypted pieces. Each side shows its progress.

The **"Can I share from here?" panel** at the top shows **YES / PARTLY / NO** and the reason. It checks:

| Check | What it tells you |
|---|---|
| Browser supports peer-to-peer (WebRTC) | Whether the browser can do this at all. Some company laptops have it turned off |
| Secure page (HTTPS) and encryption | The page must be served over https:// |
| Connection helper reachable | Whether a web filter blocks `0.peerjs.com` |
| Direct peer-to-peer from this network | Open, restricted (symmetric NAT, common at institutes), or blocked |
| Secure web relay (HTTPS, port 443) | Whether the automatic fallback route is reachable |
| Receiving large files on this device | Saved straight to disk, streamed to Downloads, or held in memory (iPhone, about 1.5 GB) |
| These files fit on this device | Shown on the receiver, per file |

Once the two devices connect, the panel shows the real outcome:
**Yes, connected (direct / same network / through relay)**, or **No** with the reason
(sender offline, link rejected, or both networks blocking connections).

## Security

- **Two layers of encryption.** WebRTC always encrypts the connection (DTLS). On top of that, every file piece and message is encrypted with **AES-256-GCM**.
- **The key is only in the link.** It sits in the part after `#`, which browsers never send to any server. The connection helper and the TURN relay only ever see encrypted data.
- **The sender checks the key.** The receiver must prove it has the key before the sender sends anything. A wrong or edited link is rejected.
- **Security code.** Both screens show a 6-digit code built from both connection certificates and the key. If the codes match, nobody is sitting in the middle of the connection.
- **Pieces can't be swapped or cut short.** Each piece is tied to its file number and position, and the receiver checks it got every piece.
- **Treat the link like a password.** Anyone who has it can download while the sender's page is open.

## Large files

| Receiver | How the file is saved | Size limit |
|---|---|---|
| Chrome / Edge on desktop | Written straight to disk as it arrives (File System Access) | None in practice |
| Firefox, Android Chrome | Streamed to Downloads by a service worker (`sw.js`) | None in practice |
| Safari on Mac | Held in memory, then saved | About 4 GB |
| iPhone / iPad (any browser) | Held in memory, then saved with **Save** or **Share → Save to Files** | About 1.5 GB |

Sending works at any size, because files are read from disk in pieces.
Both pages must stay open. The app tries to keep the screen awake.
If the connection drops, the receiver reconnects and **resumes** where it stopped.

## Deploy (free, about 2 minutes)

It's 4 files plus `vendor/`. Any HTTPS static host works:

- **Netlify Drop**: drag this folder onto https://app.netlify.com/drop
- **Cloudflare Pages**: create a project, upload the folder, no build command
- **GitHub Pages**: push to a repo, then Settings → Pages → deploy from branch

To try it locally:

```bash
python3 -m http.server 8765
```

Then open http://localhost:8765. Two tabs on the same machine work for testing.
To test with a phone, the page must be on HTTPS, so deploy it first.

## How files get through: automatic routes

The receiver tries each route in order and uses the first one that works:

1. **Direct peer-to-peer (WebRTC).** Fastest. Fails when one side is on a strict network:
   institutes, offices and mobile carriers often use "symmetric NAT" or block UDP.
2. **Secure web relay.** An encrypted WebSocket over HTTPS on port 443, so it works
   anywhere ordinary websites load. The relay only forwards data that is already AES-256 encrypted
   with a key it never sees, and it stores nothing.

The status panel says which route each device can use, and after connecting, which one was used.

### Set up the secure web relay (free, about 5 minutes, one time)

The relay is a small Cloudflare Worker (`relay/`) that runs on Cloudflare's free plan.
You need a free Cloudflare account.

```bash
cd relay
```

```bash
npx wrangler login
```

```bash
npx wrangler deploy
```

`deploy` prints a URL like `https://kerbeors-relay.<your-subdomain>.workers.dev`.
Put it in `config.js` with `wss://` in front instead of `https://`, then push:

```js
window.KFS_CONFIG = { relayUrl: 'wss://kerbeors-relay.<your-subdomain>.workers.dev' };
```

Only pages from the origins listed in `relay/wrangler.toml` (`ALLOWED_ORIGINS`) may use the relay.
The free plan comfortably covers tens of GB of relayed transfers a day. Direct transfers don't use it at all.

## Corporate and strict networks

- **No install and no admin rights needed.** It's only a web page.
- With the secure web relay set up, sharing works on any network that allows normal HTTPS browsing.
- If the **connection helper** (`0.peerjs.com`) is blocked, direct peer-to-peer can't start. The relay still works.
  You can also self-host [PeerJS Server](https://github.com/peers/peerjs-server).
  Then set `"peerServer": { "host": "...", "port": 443, "path": "/", "secure": true }` under **Advanced**.
- If you have your own TURN server, add it to `iceServers` under **Advanced**.
- Some organisations have data-loss rules about sending files outside. Check yours for work files.

## Files

- `index.html`: the page
- `app.css`: styles, with automatic light and dark mode
- `app.js`: readiness checks, encryption, transfer, flow control and resume
- `sw.js`: streams downloads to disk in Firefox and Android Chrome
- `config.js`: site settings (the relay URL)
- `relay/`: the secure web relay (Cloudflare Worker + Durable Object)
- `vendor/peerjs.min.js` (PeerJS 1.5.4) and `vendor/qrcode.js`: bundled copies, so company web filters that block CDNs don't break the app
