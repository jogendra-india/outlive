# outlive

**Which of your smart gadgets would outlive the company that made them?**

Belkin switched off the Wemo cloud. Bose ended cloud support for SoundTouch. The Neato vacuum app stopped working. The hardware was fine each time. The server was gone.

`outlive` looks at the gadgets on your home Wi-Fi and tells you which ones likely keep working if their maker shuts down, and which ones are living on borrowed time.

![Example result: 4 of my 12 smart gadgets are on borrowed time](docs/demo-card.png)

*A made-up home, drawn by `outlive demo --card`.*

> **Early version.** So far `outlive` has only been tested on a simulated home, not on real gadgets. Treat its answers as a first hint, and please [report what it gets wrong](https://github.com/jogendra-india/outlive/issues).

## Try it

You need Python 3.9 or newer, and nothing else. With [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/jogendra-india/outlive outlive scan
```

Or with pip:

```bash
pip install git+https://github.com/jogendra-india/outlive
outlive scan
```

A scan takes about 8 seconds and needs no account, no password and no admin rights.

Only scan a network that you own or have permission to scan.

## What it can do

| Command | What you get |
| --- | --- |
| `outlive scan` | A verdict for each gadget found on your network |
| `outlive scan --card` | The same, plus a picture to share (needs `pip install pillow`) |
| `outlive scan --json` | The same as data |
| `outlive check ring` | One brand looked up, handy before you buy |
| `outlive demo` | The result for a made-up home |

The picture shows brands and counts only. It never shows gadget names, addresses or your network.

## What the verdicts mean

| Verdict | Meaning |
| --- | --- |
| Likely to keep working | It is controlled inside your home |
| Partly needs its maker | Some control stays, some would stop |
| On borrowed time | App control goes through the maker's servers |
| Already cut off | The maker has ended the service |

These are likely outcomes for a brand, not a promise about your exact model. A wall switch or a button on the gadget often still works even when the app does not.

## How it decides

1. **Find.** It asks the network who is there, using the same discovery messages that phones and TVs use (mDNS and SSDP), and reads your computer's own list of neighbours.
2. **Recognise.** It compares the answers with discovery patterns for 259 gadget types.
3. **Judge.** Each type has a known way of being controlled: over your own network, or through the maker's servers. A cloud gadget that also speaks HomeKit or Matter counts as "partly", because that path works inside your home.

The patterns and connection types come from the [Home Assistant](https://www.home-assistant.io/) project, whose contributors have worked out how hundreds of gadgets really talk. `outlive check` covers 931 types, including ones that cannot be spotted on a network. Shutdowns that have already happened are listed by hand in [`notes.json`](src/outlive/data/notes.json), each with a source.

A weak clue, such as a network chip that many brands share, is shown as "maybe" and left out of the score.

## Privacy

`outlive` sends nothing to the internet. There is no telemetry and no update check. During a scan it sends:

- mDNS and SSDP questions to your local network
- one empty packet to each address in your /24 network, so that your computer learns who is there
- name lookups for those addresses to your router
- a request for the description page that a gadget itself advertises, and only to that same gadget

It does not try passwords, scan ports or change any setting. It refuses networks that are not private.

## Limits

- It can only see the network your computer is on. Guest networks, some mesh systems and VPNs hide gadgets.
- Zigbee, Z-Wave and Bluetooth gadgets do not show up. Their hub might.
- Many cheap gadgets use a generic chip and stay "not recognised".
- "Likely to keep working" means that local control exists. Setup, updates and voice features may still need the maker.
- Windows may ask whether Python can use the network. Without that permission the scan finds very little.

## What has been tested

- Automated tests on Linux, macOS and Windows, with Python versions from 3.9 to 3.14. They check the matching and the parsing, and do not scan a network
- A full scan of a simulated home on Linux: eight stand-in gadgets that answer over real network sockets (`sudo python3 tools/simulated_home.py`)
- A scan of real discovery software on Linux: Avahi, MiniDLNA and dnsmasq

Not tested yet: physical gadgets, real home routers, and a real scan on macOS or Windows. If you try it on one of these, please open an issue with what it got right and wrong. Remove names and addresses first.

## Help make it better

The most useful contribution is a shutdown that is missing. Add an entry to [`notes.json`](src/outlive/data/notes.json) with the date, one sentence on what still works, and a link to the maker's notice or a news report.

To refresh the gadget data from a Home Assistant Core checkout:

```bash
python3 tools/build_data.py path/to/home-assistant/core
```

To run the tests:

```bash
pip install pytest pillow
python -m pytest
```

## Related projects

- [Home Assistant](https://www.home-assistant.io/) controls gadgets locally, and is a good next step for many that `outlive` flags.
- [Consumer Rights Wiki](https://consumerrights.wiki/) records products that lost features after they were sold.

## Licence

The code is [MIT](LICENSE). The gadget data is derived from Home Assistant Core under the [Apache License 2.0](src/outlive/data/LICENSE-APACHE-2.0.txt); see the [notice](src/outlive/data/NOTICE.txt). This project is not affiliated with Home Assistant or with any company named here.
