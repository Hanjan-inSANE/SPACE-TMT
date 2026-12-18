# SPACE-TMT editor

SPACE-TMT is a local research application for creating data flow diagrams (DFDs) of satellite and unmanned aircraft systems, identifying modeled exposures and tracing each finding back to the records that support it. **The application imitates the [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool).** The SPACE-TMT software, evidence interpretations and rule engine are independent of Microsoft.

[User guide](docs/USER_GUIDE.md) · [Library reference](docs/reference/) · [Example models](examples/2-502-ice/) · [Methodology](docs/METHODOLOGY.md) · [Evidence guide](docs/EVIDENCE.md) · [Research workspace](research/)

## First run

Use Python 3.10 or newer. Open a terminal in this directory, where `server.py`, `web/` and `resources/` are together. The following commands assume that `python` starts Python 3. Use `python3` on macOS or Linux and `py -3` on Windows if necessary.

```sh
python --version
python server.py
```

On Windows, [start.cmd](start.cmd) also locates a Python 3 installation and starts the server. Open [127.0.0.1:8765](http://127.0.0.1:8765/) in a desktop browser. If another application uses this port, run `python server.py --port 8766` and visit [127.0.0.1:8766](http://127.0.0.1:8766/). Stop with **Ctrl+C**. Opening the HTML file directly bypasses the local server and will not load the library correctly.

Drawing, evaluation and export work offline. **Retrieve CVEs** sends a product search to NVD when you request it. The research datasets and Node.js are unnecessary for ordinary use.

## Inspect a complete diagram

1. Save any work already on the canvas with **Download model**. Click **Open model** and choose [system.space.json](examples/2-502-ice/system.space.json) from the local copy.
2. Choose **Identified threats → Entire model**. The reference library reports 12 affected exchanges across two threat types. A single threat can apply to several flows. Each finding describes the model's assumptions.
3. Select **2.0 BN ICE server**, choose **Check DFD → Compare a refinement**, then select [function.space.json](examples/2-502-ice/function.space.json). The comparison checks the external interfaces and trust transitions.
4. Use **Open model** to load the function view itself. The [walkthrough](examples/2-502-ice/) maps system processes to functions, identifies added assumptions and shows a control change with a predictable effect on the results.

[![System diagram of the worked example](examples/2-502-ice/figures/system.png)](examples/2-502-ice/figures/system.png)

This example follows a published communications exercise. It illustrates how to refine the same diagram at two levels. It does not describe a complete satellite or drone architecture.

## Make a first finding

Drag **File and volume repository** from **Data Store** and **Computing** from **Process**. Set **Representation** on the repository to **file**. Choose **Store access** from **Data Flow**, click the repository and then the process. Set the flow's **Operation** to **read** and **Authorization** to **not enforced**. Look for **Unauthorized file read**. Change **Authorization** to **enforced** and that finding disappears. The [full exercise](docs/USER_GUIDE.md#draw-a-two-way-file-exchange) adds the return flow and explains how to interpret an unset value.

## Model files and interoperability

| File | Purpose | What to keep |
|---|---|---|
| `.space.json` | Native editable model | Use this as the working copy, including cross-diagram refinement references. |
| `.tm7` | Microsoft model interchange | Export a drawing with an embedded knowledge base. Reopen exports in SPACE-TMT. Use the [example files](examples/2-502-ice/ms-tmt/) to test your installation. |
| [SPACE_CURRENT.tb7](web/SPACE_CURRENT.tb7) | Microsoft stencil and property template | The native representation flattens the library hierarchy. The standalone template contains list properties. |

The free-text Product field travels in SPACE JSON and in the editor's TM7 export. Search results remain outside the saved diagram. SPACE-TMT runs the identification logic in [kb_match.mjs](web/kb_match.mjs). Opening the exported drawing in Microsoft TMT does not execute that JavaScript. Keep a JSON backup before exchanging drawings.

## Inspect the library

| Question | File or guide |
|---|---|
| Which functions belong to a system? | [Stencil hierarchy](docs/reference/README.md#stencils) |
| What does a property mean, and which KB object supports it? | [Property evidence](docs/EVIDENCE.md) and [catalog JSON](web/kb/catalog.json) |
| What triggers a threat? | [Threat reference](docs/reference/README.md#threats) and [executable branch data](web/kb/threat_catalog.json) |
| How do source, target and boundaries affect the result? | [Classification and matching](docs/METHODOLOGY.md) |
| How can I verify the release or add a record? | [Research procedures](research/README.md) |

## Verify the editor

With Python and Node.js 20 or newer on PATH, run the commands below from this directory. No npm packages are required.

```sh
python -B tests/check.py
node examples/2-502-ice/verify.mjs
python -B research/reference.py --check
```

The first command validates the installed catalogs, native template, local export endpoint, property domains, matcher behavior, source references and simulated editor events. The second checks the two diagrams, their shared interfaces and control changes. The third detects documentation drift. See [troubleshooting](docs/USER_GUIDE.md#troubleshooting) for launch and import issues and [source notes](SOURCES.md) for attribution.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
