# SPACE TMT user guide

SPACE TMT is an independent tool that **imitates the diagramming and threat-review workflow of the [Microsoft Threat Modeling Tool (MS-TMT)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool)**. The SPACE editor runs locally in a desktop browser. Its bundled knowledge base (KB) supplies stencils, properties, threat descriptions and detection rules for satellite and unmanned aircraft systems.

For a first session, [start the editor](#start-the-editor), [draw a two-way file exchange](#draw-a-two-way-file-exchange) and [save a copy](#save-open-and-exchange-models). To examine a complete model first, [open the paired example](#open-the-paired-example).

## Start the editor

1. Download or clone the repository. Extract a ZIP download before running anything.
2. Open a terminal in the **SPACE-TMT folder containing [server.py](../server.py)**. Check that the adjacent `web` and `resources` directories and `build.json` are present. Keep these files together.
3. Use Python 3.10 or later. The local editor needs only the Python standard library. Use one of the commands below.

   | Environment | Check Python | Start the server |
   |---|---|---|
   | Windows PowerShell with the Python launcher | `py -3 --version` | `py -3 -B server.py` |
   | Windows with Python on PATH | `python --version` | `python -B server.py` |
   | macOS or Linux | `python3 --version` | `python3 -B server.py` |

   On Windows you can also double-click [start.cmd](../start.cmd). Leave the terminal open while editing.
4. Wait for the server to print its address. Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) in a desktop browser. Use the HTTP address so the editor can load its library and reach the local exporter.
5. Check that **Library**, the canvas and **Inspector** appear. The page can reopen a previously saved diagram. Download a copy before opening another model.

To choose another port, append `--port 8766` to the start command and open [http://127.0.0.1:8766/](http://127.0.0.1:8766/). The server listens on the local loopback address. To stop it, press **Ctrl+C** in its terminal. You can draw, inspect findings and export models offline. A live product lookup requires access to the National Vulnerability Database (NVD).

## Draw a two-way file exchange

This exercise models a program that reads a file, transforms its contents and writes the result back. It deliberately uses different access-control settings for the two operations. Start with an empty canvas. To keep an existing drawing open, start a second server on another unused port.

1. Replace **Untitled threat model** at the top with `File processing example`.
2. In **Library → Stencils**, search for `File and volume repository`. Drag the repository from **Data Store** onto the left side of the canvas. In **Inspector → Details**, set **Instance name** to `Mission files`. Under **Attribute values**, expand **Storage and format** and choose **Representation → file**. Scroll inside the Inspector to reach a field.
3. Search for `Computing`. Drag the **Computing** group header under **Process** to the right of the store. Name it `File processor`. Clicking the header expands its functions. Dragging the header places the system process itself.
4. Search for `Store access` under **Data Flow**. Click this stencil, click **Mission files**, then click **File processor**. The arrow follows the data returned by the read. The new arrow is selected.
5. In **Details**, set **Instance name** to `Input file`, **Operation** to **read**, and **Authorization** to **not enforced**. Leave the other choices blank.
6. Choose **Store access** again. Click **File processor** first and **Mission files** second. Name this second arrow `Processed file`. Set **Operation** to **write** and **Authorization** to **enforced**.
7. Click **Check DFD** above the canvas. The expected message is “No flow or process connectivity issues found.” If there are issues, the button reads **DFD checks** followed by a count. Click an issue to inspect its element or flow.
8. Open **Inspector → Identified threats → Entire model**. Expect **1 threat type · 1 match**. Open **Unauthorized file read**. Its affected element is **Mission files**, the source of the outgoing read flow. The write has its own authorization setting.

To see how a control affects detection, select the **Input file** arrow, return to **Details** and change **Authorization**. Reopen **Identified threats → Entire model** after each change.

| Authorization on the read | Expected matches | Interpretation |
|---|---:|---|
| **not enforced** | 1 | The reader receives file contents without an authorization check in the model. |
| **enforced** | 0 | The declared control excludes this scenario. |
| **Select value…** | 0 | The control is unknown. The rule requires evidence that it is absent. |

Both zero-result cases deserve different handling in a review. Confirm an asserted control against the design. Record an unknown control as a question for the system owner. A blank field gives no assurance that the operation is protected.

## Choose and connect stencils

A **stencil** defines a role and its available properties. An **instance** is one use of that stencil in the drawing. Two instances can have different names, products, deployments and controls. Renaming an instance changes the label. The selected stencil and values determine what the evaluator can use.

| Library category | Use it for | Practical choice |
|---|---|---|
| **Process** | A system or function that transforms information | Start with the system responsibility. Expand its group to find a more specific function when the internal behavior matters. |
| **Data Store** | Information retained between operations | Choose a store by what it retains. Connect the process that reads or writes it. |
| **External Entity** | A person, device or service outside the modeled responsibility | Show only the information that passes across its interface. |
| **Data Flow** | A directed transfer of information | Choose the content or operation, then set the path, medium and controls that actually apply. |
| **Trust Boundary** | A change in who controls or can rely on the enclosed state | Place one **Generic Trust Boundary** instance around each distinct trust domain. |

The library uses one canvas for both systems and functions. Clicking a category expands or collapses it. A shared function can appear under several systems. Search also matches source names and identifiers. Clear the search field to restore the full hierarchy.

### Edit values and inspect their basis

- Select one element or arrow and open **Details**. **Classification and comparison** describes the role and its distinction from related roles. **Mapped KB objects** lists the source objects associated with the stencil.
- Expand a property group as needed. **Value evidence** shows the references for the selected value, or the available references for the field when it is unset. A KB reference explains why a choice exists. Your design evidence determines whether to select it.
- A **fixed** value follows from the stencil. If the actual component contradicts it, choose a suitable role. To clear an editable field, choose **Select value…**.
- Keep **Platform** and **Deployment** separate. A ground component may support a satellite. Its placement is still ground. Check the values on the flow and both endpoints before drawing a conclusion about an exchange.

### Draw valid flows

Choose a flow once per arrow. Click its source first and target second. Press **Esc** or click **Cancel connection** to leave connection mode. To reverse a mistaken direction, select the flow, record its properties, delete it and create the correctly directed flow.

Every flow needs two different endpoints and at least one process. A boundary cannot be an endpoint. Connect a store to an external entity through the process that handles the exchange. Show both directions explicitly when both carry information.

| Exchange | Direction and checks |
|---|---|
| Store read, export or enumeration | Store → process. Use **Store access** and set **Operation**. |
| Store write, creation, deletion or append | Process → store. Use **Store access** and set **Operation**. |
| Uplink | Ground or user site → vehicle. Set the endpoint deployments. |
| Downlink | Vehicle → ground or user site. |
| Crosslink or onboard bus | Both endpoints are on vehicles. An internal bus must have compatible local transport properties. |
| Satellite navigation signal | External GNSS source → vehicle process with a GNSS receiver role or capability. |

For a radio network, choose **RF** under **Signal medium**. A wired link conflicts with RF. A receive-only transceiver cannot send the signal. A process should have at least one valid input and output. Incomplete connectivity can produce a warning while the drawing is in progress. Invalid flows are excluded from matching.

### Place boundaries and move groups

Drag **Generic Trust Boundary** onto the canvas. Use its corner handle to resize it and give the domain a meaningful **Instance name**. Place each element completely inside or outside each boundary. Two domains may be disjoint or one may be fully inside the other. Avoid partly overlapping or coincident boxes.

The evaluator compares the domains containing the two endpoints. A transfer from domain A to a separate domain B exits A and enters B. A line passing over another box adds no extra transition. An ambiguous endpoint cannot establish a required crossing. The boundary name has no effect on detection.

Drag from empty canvas space to select an area. The selection includes ordinary elements touched by the rectangle. To include a boundary, enclose the entire box. A flow is included if both endpoints are selected or the midpoint between their centers lies in the rectangle. Check the selection count in the Inspector before moving or deleting.

- Drag any selected element to move the group. To move a domain and its contents together, select both the box and its members. Connected flows follow their endpoints.
- Click empty canvas space to clear the selection. To delete a selection, use **Delete selected** or press **Delete** or **Backspace** while focus is outside an input field. Deleting an endpoint also removes attached flows. Download a checkpoint before substantial edits.

## Interpret findings and sources

**Library → Threat catalog** browses the available threats by family and mechanism, even on an empty canvas. Search by name, stencil or source. **Inspector → Identified threats** shows matches for the current drawing. It updates when model facts change.

1. Choose **Entire model** for an overview. The tab badge counts matches across the drawing. The heading distinguishes unique threat types from total matches.
2. Select one element or flow and reopen **Identified threats** to narrow the view. **Selected element** shows threats attached to that element. **Selected flow** also includes findings that rely on that exchange, even if the affected object is an endpoint.
3. Open a finding. Check the affected instance and its role, such as **Source of an outgoing flow** or **Target of an incoming flow**. Follow the displayed route back to the diagram. Use **← Identified threats** to return to the list.
4. Expand **Applicable stencils**, **Threat sources** and **Affected assets**. Where available, inspect **Control definitions**, **Related vulnerabilities**, **Related mitigations** and **Related threat actors**. These contextual links help reviewers investigate a finding. They do not establish that a particular vulnerability is present or an actor is involved.

For the file example, review **ATTACK:T1005** and **D3FEND:File**. The [stencil catalog](../web/kb/catalog.json) records source objects and property evidence. The [threat catalog](../web/kb/threat_catalog.json) contains the `unauthorized-file-read` record and its evidence and conditions. These files let a reviewer follow the model facts back to the source records.

Several condition branches can support one match for the same threat and instance. A more specific match can cover a general one on the same operation. Separate flows and mechanisms can still produce separate findings. Rules that require multiple connected exchanges must have a matching path through the same elements. A match identifies a scenario for review. Confirm controls, consequences and applicability before assigning risk.

## Open the paired example

The example covers brigade and battalion communications and an illustrative battalion operations log. Recording, transcription, trust domains and some link media are modeling assumptions. Read the [example notes](../examples/2-502-ice/README.md) before treating a diagram as a description of the source architecture.

1. Save your work. Click **Open model** and choose [system.space.json](../examples/2-502-ice/system.space.json) from the extracted files.
2. Select **2.0 BN ICE server**. Click **Check DFD → Compare a refinement**. Choose [function.space.json](../examples/2-502-ice/function.space.json). The comparison reads the file and leaves the system drawing open.
3. Expect “External interfaces match by role, direction, properties and required trust crossings.” A failure lists issues to investigate. Check the files are a matched pair, particularly after editing a flow or moving an element across a boundary.
4. Click **Open model** and choose the function file to edit it. Trace the server functions and their channel membership store. Open **Identified threats → Entire model** to compare the findings.

| Reference file | Canvas elements including boundaries | Directed flows | Threat types | Matches |
|---|---:|---:|---:|---:|
| System | 42 | 61 | 2 | 12 |
| Function | 59 | 81 | 2 | 12 |

The function view refines 11 processes into 28 functions. It preserves 61 inherited exchanges and adds 20 internal flows. Both views include 14 external entities, six stores and 11 trust domains. Both show eight **Wi-Fi interference** matches and four **Radio link interference** matches with the reference library. Opposite flows can share a physical channel, so two matches may describe a single shared exposure.

### Compare your own refinement

For a single process, first save the system diagram. Create a separate detail model with the selected system’s subordinate functions. Preserve the external peers with the same stencil and unique instance names. Preserve each incoming and outgoing exchange, its attributes and required boundary crossings. Use consistent boundary names. Add internal exchanges between functions as needed. Save the detail file, reopen the system diagram, select its process and use **Compare a refinement**.

The supplied whole-model example uses explicit JSON links. Its detail model declares `decomposition.scope` as `all-processes` and records the system process IDs in `parentNodeIds`. Functions use `parentNodeId`, counterparts can use `refParentNodeId`, and inherited flows use `refParentFlowId`. The comparison checks the complete set of inherited interfaces, including names, endpoints and trust transitions. The editor preserves these links when present. Placing a function under a library heading does not automatically link two separate drawings.

## Save, open and exchange models

| Toolbar action | Result | When to use it |
|---|---|---|
| **Download model** | Editable `.space.json` | Keep this as the project master. It includes geometry, values and any refinement links. |
| **Open model** | Loads a SPACE JSON file or compatible `.tm7` | Replaces the current drawing and its local autosave. Download the current drawing first. |
| **MS-TMT model** | A `.tm7` drawing with an embedded template | Exchange a diagram and its properties. Try the [system export](../examples/2-502-ice/ms-tmt/system.tm7) or [function export](../examples/2-502-ice/ms-tmt/function.tm7). |
| **MS-TMT template** | [SPACE_CURRENT.tb7](../web/SPACE_CURRENT.tb7) | Use the stencil and list-property definitions in Microsoft TMT. The template contains no project drawing. |

The browser keeps one current drawing in local storage for that browser profile, address and port. Changing the model title does not create another save slot. Clearing site data can erase local work. Keep separate downloaded files for each version and diagram. If a restored model shows **Review migrated values**, compare the previous classification with the active fields before saving a new copy.

The MS-TMT template flattens the SPACE hierarchy. The SPACE engine evaluates the threat rules locally. Keep the JSON master for cross-file references and repeatable analysis. The importer recognizes SPACE template identifiers. Arbitrary third-party TM7 templates can use different identifiers. See [Microsoft's getting-started guide](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-getting-started) for the Microsoft application.

## Look up product CVEs

1. Select a component or exchange with an identifiable product. In **Details → Attribute values → Product**, type the public product name and version, up to 160 characters. Leave it blank when the implementation is unknown.
2. Set **Count** from 1 to 20. The default is 5. Click **Retrieve CVEs**. This action sends the product query to the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) through the local server. Keep sensitive system names and private identifiers out of the query.
3. Review the publication date, match label and available CVSS information. Results are ordered by NVD publication time, newest first. **Affected product** uses product information in an NVD configuration. **Description** indicates a text match. Open the CVE link to check affected versions, prerequisites and vendor guidance.

The product string is saved in the model. The TM7 export carries it as text. The standalone TB7 template supports list attributes. Search results remain separate from diagram findings and are excluded from model downloads. The server caches results in memory for 15 minutes. An optional `NVD_API_KEY` can be supplied to the server through the environment before startup. Keep credentials out of model files and source control.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Troubleshooting

| Symptom | What to check |
|---|---|
| The page is blank or the library never loads | Start the local server, open the printed HTTP address and reload. A local `file://` URL bypasses the server. |
| The terminal reports a busy port | Choose another port. If the old canvas appears empty on the new port, open a downloaded model or return to the original address. |
| The server reports a library verification failure | Restore a complete matching release, including `build.json`, catalogs and export resources. Mixing files across versions can invalidate the checks. |
| Clicking an element starts a connection | Use **Cancel connection** or **Esc**, then select the element again. |
| A field is missing | Check that only one instance is selected, open **Details**, expand property groups and scroll inside the Inspector. Fields vary by stencil. |
| A finding seems absent | Select **Entire model**. Review **DFD checks**, the flow direction, operation, platform, deployment, control values and boundary containment. Preserve unknowns until there is evidence for a value. |
| **Compare a refinement** is missing | Select a system-level **Process** on the canvas first, then open **Check DFD**. Use the detail JSON file for comparison. |
| TM7 export fails | Fix invalid flows, contradictory properties and boundary placement. The local exporter allows up to 2,000 elements, 4,000 flows and a 5,000,000-byte request. Retain an editable JSON copy. |
| CVE retrieval times out or returns few matches | Use a precise public vendor, product and version. Check connectivity and allow time between requests. Rate limiting or an incomplete product description can affect results. |

To verify a local installation, use Python and Node.js 20 or later from the folder containing `server.py`. Run `python -B tests/check.py`, substituting `py -3` or `python3` for `python` as appropriate. The offline checks exercise the bundled library, data-flow rules, model handling and local export. A successful run ends with **All checks passed.**
