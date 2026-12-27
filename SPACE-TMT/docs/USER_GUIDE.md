# User guide

This guide explains how to draw a data flow diagram (DFD) in the SPACE-TMT editor, read the identified threats and exchange models.

[Library and rules](LIBRARY.md) · [Evidence guide](EVIDENCE.md) · [Library reference](reference/) · [Examples](../examples/)

The library provides 210 stencils and 327 threats from 24 knowledge bases (KBs). Each threat lists the TTPs (tactics, techniques and procedures) behind it. [Library and rules](LIBRARY.md) explains their meaning and origin. The workflow follows the [Microsoft Threat Modeling Tool (MS-TMT)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool).

For a first session, [start the editor](#start-the-editor), [draw a two-way file exchange](#draw-a-two-way-file-exchange) and [save a copy](#save-open-and-exchange-models). To examine a complete model first, [open the paired example](#open-the-paired-example).

## Start the editor

1. Download or clone the repository. Extract a ZIP download before running anything.
2. Open a terminal in the directory that contains [server.py](../server.py). Keep `web`, `resources` and `build.json` next to it.
3. Use Python 3.10 or newer. The editor needs only the Python standard library.

   | Environment | Check Python | Start the server |
   |---|---|---|
   | Windows PowerShell with the Python launcher | `py -3 --version` | `py -3 -B server.py` |
   | Windows with Python on PATH | `python --version` | `python -B server.py` |
   | macOS or Linux | `python3 --version` | `python3 -B server.py` |

   On Windows, a double-click on [start.cmd](../start.cmd) also starts the server. Keep the terminal open while editing.
4. Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) in a desktop browser.
5. Check that **Library**, the canvas and **Inspector** appear. The page restores the last diagram of the browser. Download a copy of it before opening another model.

If another application uses port 8765, add `--port 8766` to the command and open the address that the server prints. Press **Ctrl+C** in the terminal to stop.

## Draw a two-way file exchange

This exercise models a program that reads a file, transforms it and writes the result back. The two operations have different access control settings. Start with an empty canvas.

1. Replace **Untitled threat model** at the top with `File processing example`.
2. In **Library → Stencils**, search for `File and volume repository`. Drag the repository from **Data Store** onto the left side of the canvas. In **Inspector → Details**, set **Instance name** to `Mission files`. Under **Attribute values**, expand **Storage and format** and choose **Representation → file**.
3. Search for `Computing`. Drag the **Computing** group header under **Process** to the right of the store and name it `File processor`. A click on the header expands its functions. Dragging it places the system process.
4. Search for `Store access` under **Data Flow**. Click this stencil, then **Mission files**, then **File processor**. The arrow follows the data that the read returns.
5. In **Details**, set **Instance name** to `Input file`, **Operation** to **read** and **Authorization** to **not enforced**. Leave the other values open.
6. Choose **Store access** again. Click **File processor** first and **Mission files** second. Name this arrow `Processed file`. Set **Operation** to **write** and **Authorization** to **enforced**.
7. Click **Check DFD** above the canvas. The expected message is “No flow or process connectivity issues found.” If there are issues, the button reads **DFD checks** with a count. Click an issue to select its element or flow.
8. Open **Inspector → Identified threats → Entire model**. Expect **7 threats · 7 matches**, one of them unprotected. Open **Information disclosure from file and volume repository**. Its affected element is **Mission files**, the source of the read.

To see the effect of a control, select the **Input file** arrow, change **Authorization** in **Details** and open **Identified threats → Entire model** again.

| Authorization on the read | Information disclosure from the file | All matches | Meaning |
|---|---|---:|---|
| **not enforced** | **Unprotected** | 7 | The model states that a reader receives the contents without an authorization check. |
| **Select value…** | **Check protection** | 7 | The control is unknown. Ask the system owner. |
| **enforced** | Closed | 6 | The stated control closes the path. Confirm it against the design. |

Five of the other matches concern **File processor**, and one concerns the use of **Mission files**. The model leaves their protections or properties open, so they are marked **Check protection**.

## Choose and connect stencils

A **stencil** defines a role and its properties. An **instance** is one use of the stencil in a drawing. The rules read the stencil and the values of an instance. The name is a label for the reader.

| Library category | Use it for | Practical choice |
|---|---|---|
| **Process** | A system or function that transforms information | Start with the system. Expand its group for a function when the internal behavior matters. |
| **Data Store** | Information kept between operations | Choose a store by what it keeps. Connect the process that reads or writes it. |
| **External Entity** | A person, device or service outside the modeled scope | Show the information that passes across its interface. |
| **Data Flow** | A directed transfer of information | Choose the content or operation, then set the path, medium and controls. |
| **Trust Boundary** | A change of control over the enclosed elements | Place one **Generic Trust Boundary** around each trust domain. |

One canvas serves systems and functions. A shared function appears under each of its systems. The search also matches KB names and identifiers. Clear the search field to restore the full hierarchy.

### Edit values and inspect their basis

- Select one element or arrow and open **Details**. **Classification and comparison** describes the role and compares it with related roles. **Mapped KB objects** lists the KB objects behind the stencil.
- **Value evidence** shows the KB objects behind the selected value, or behind the whole property while it is unset. The KB explains why the choice exists. The design of the modeled system decides the value.
- A **fixed** value follows from the stencil. If the real component has another value, choose another stencil. To clear an editable property, choose **Select value…**.
- Keep **Platform** and **Deployment** apart. A ground component that supports a satellite has the platform *satellite* and the deployment *ground*.

### Draw valid flows

Choose the flow for each arrow, click its source and then its target. Press **Esc** or click **Cancel connection** to leave connection mode. To reverse an arrow, delete it and draw it again.

Every flow has two different endpoints and at least one process. A store and an external entity connect through the process that handles the exchange. Draw both directions when both carry information.

| Exchange | Direction and checks |
|---|---|
| Store read, export or enumeration | Store → process. Use **Store access** and set **Operation**. |
| Store write, creation, deletion or append | Process → store. Use **Store access** and set **Operation**. |
| Uplink | Ground or user site → vehicle. Set the deployment of both endpoints. |
| Downlink | Vehicle → ground or user site |
| Crosslink or onboard bus | Vehicle → vehicle, or two functions of one vehicle for a bus |
| Satellite navigation signal | External GNSS source → vehicle process with a GNSS receiver |

For a radio network, choose **RF** under **Signal medium**. A transceiver sends or receives according to its role. A process has at least one input and one output. The checker shows a warning while a drawing is incomplete, and the rules use only valid flows.

### Place boundaries and move groups

Drag **Generic Trust Boundary** onto the canvas, resize it with its corner handle and give the domain an **Instance name**. Place each element completely inside or outside each boundary. Two domains are either separate or nested.

The rules compare the domains of the two endpoints. A transfer from domain A to a separate domain B exits A and enters B.

Drag from empty canvas space to select an area. The selection includes the elements that the rectangle touches, the boundaries that it encloses completely, and the flows whose endpoints are selected. The Inspector shows the count.

- Drag any selected element to move the group. To move a domain with its contents, select the box and its members.
- Click empty canvas space to clear the selection. Use **Delete selected**, **Delete** or **Backspace** to delete it. Deleting an endpoint also removes its flows.

## Interpret findings and sources

**Library → Threat catalog** lists all threats by family and stencil. **Inspector → Identified threats** shows the matches for the current drawing and updates with every change.

A threat is one action on one stencil, such as *Information disclosure from file and volume repository*. Its **Identification conditions** list the attack paths. All conditions of a path must hold, and one path is enough.

| Status | Meaning |
|---|---|
| **Unprotected** | The model meets the conditions of an attack path, and every protection of the path is set as absent. |
| **Check protection** | The model meets the conditions of an attack path, and a protection or a property of the element is unknown. A value is open, the path has no protection property, or the system stencil has no property for a condition of its function. |

A protection that is in place closes the path. Several paths can support one match of the same threat and element, and the match lists all of them.

1. Choose **Entire model** for an overview. The heading shows the number of threats and the number of matches. One threat can match several elements.
2. Select an element or flow and reopen **Identified threats** to narrow the view. **Selected element** shows the threats of that element. **Selected flow** adds the findings that rely on that exchange.
3. Open a finding. Check the affected instance and its role, such as **Source of an outgoing flow**. The displayed route leads back to the diagram. **← Identified threats** returns to the list.
4. Read **Attack methods** for the ways in which an attacker carries out the threat, **TTPs** for the attacks behind the finding and the asset that each one targets, then **Mitigations** for the responses. **Vulnerabilities** and **Threat actors** give background for the review.

Under each mitigation, vulnerability and threat actor, a line names the TTP that links it to the threat. Objects of the TTPs of the threat come first. A group named **through related TTPs** holds the objects of other TTPs with the same action on the same stencil.

A match identifies a scenario to review. Confirm the controls, the consequence and the applicability before assigning a risk.

### Look up a KB object

**Library → KB objects** lists every object of the 24 KBs with filters for type and KB. Choose an object to see its stencils, its threats, the objects that placed it there and its related objects. An object without a stencil or threat shows the reason.

The `deprecated` tag marks every object that its publisher has deprecated, revoked or made obsolete. Point at the tag to read the original status.

The [evidence guide](EVIDENCE.md#4-from-a-ttp-to-a-finding) follows the file example from `ATTACK:T1005` and `D3FEND:File` to the finding.

## Open the paired example

The [2/502 IR example](../examples/2-502-ice/) covers brigade and battalion communications and an illustrative operations log. Its README lists the modeling assumptions.

1. Click **Open model** and choose [system.space.json](../examples/2-502-ice/system.space.json).
2. Select **2.0 BN ICE server**. Click **Check DFD → Compare a refinement** and choose [function.space.json](../examples/2-502-ice/function.space.json). The system drawing stays open.
3. Expect “External interfaces match by role, direction, properties and required trust crossings.” Otherwise the result lists the differences.
4. Click **Open model** and choose the function file to inspect the functions. Open **Identified threats → Entire model** to compare the findings.

| Model | Canvas elements with boundaries | Flows | Threats | Matches |
|---|---:|---:|---:|---:|
| System | 42 | 61 | 24 | 341 |
| Function | 59 | 81 | 31 | 502 |

The function diagram refines 11 processes into 28 functions. It keeps the 61 flows of the system diagram and adds 20 internal flows. Both diagrams have 14 external entities, six stores and 11 trust domains.

### Compare your own refinement

For one process, save the system diagram and create a separate model with the functions of that system. Keep each external peer with the same stencil and a unique name. Keep each incoming and outgoing flow with its values and boundary crossings, and use the same boundary names. Add the internal flows between the functions. Save the file, open the system diagram, select the process and use **Compare a refinement**.

The supplied pairs refine a whole model with explicit links. The function file declares `decomposition.scope` as `all-processes` and lists the system processes in `parentNodeIds`. Functions use `parentNodeId`, counterparts use `refParentNodeId` and inherited flows use `refParentFlowId`. The editor keeps these links when it saves a file.

## Save, open and exchange models

| Toolbar action | Result | Use |
|---|---|---|
| **Download model** | Editable `.space.json` | Project master with geometry, values and refinement links |
| **Open model** | Loads a SPACE-TMT JSON file or a compatible `.tm7` | Replaces the current drawing and its autosave. Download the current drawing first. |
| **MS-TMT model** | `.tm7` drawing with an embedded template | Exchange of a diagram and its properties. Try the [system export](../examples/2-502-ice/ms-tmt/system.tm7) or the [function export](../examples/2-502-ice/ms-tmt/function.tm7). |
| **MS-TMT template** | [SPACE_CURRENT.tb7](../web/SPACE_CURRENT.tb7) | Stencils and list properties for use in MS-TMT |

The browser keeps one current drawing for each browser profile, address and port. Clearing the site data erases it, so keep a downloaded file for each version. If a restored model shows **Review migrated values**, compare the previous classification with the active fields before saving a new copy.

The MS-TMT template has a flat stencil list. SPACE-TMT evaluates the threat rules and keeps the refinement links, so use the JSON file as the master. The importer recognizes the identifiers of the SPACE-TMT template. See the [MS-TMT getting-started guide](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-getting-started) for the Microsoft application.

## Look up product CVEs

1. Select an element or flow with an identifiable product. In **Details → Attribute values → Product**, enter the public product name and version, up to 160 characters.
2. Set **Count** from 1 to 20 and click **Retrieve CVEs**. The local server sends the product name to the [National Vulnerability Database (NVD) CVE API](https://nvd.nist.gov/developers/vulnerabilities). Keep sensitive system names out of the query.
3. Review the publication date, the match label and the CVSS information. The newest results come first. **Affected product** marks a match in the product configuration of the NVD, and **Description** marks a text match. Open the CVE link for affected versions and vendor guidance.

The model file and the TM7 export keep the product name. Search results stay in the editor, and the server caches them for 15 minutes. An optional `NVD_API_KEY` environment variable supplies a key at startup.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Troubleshooting

| Symptom | What to check |
|---|---|
| The page is blank or the library stays empty | Start the local server, open the printed HTTP address and reload. |
| The terminal reports a busy port | Choose another port. Each port has its own saved canvas, so open a downloaded model or return to the original address. |
| The server reports a library verification failure | Restore a complete release with `build.json`, the catalogs and the export resources of the same version. |
| A click on an element starts a connection | Use **Cancel connection** or **Esc**, then select the element again. |
| A property is missing | Select one instance, open **Details**, expand the property groups and scroll. Properties differ between stencils. |
| A finding seems absent | Select **Entire model**. Review **DFD checks**, the flow direction, operation, platform, deployment, control values and boundary containment. |
| **Compare a refinement** is missing | Select a system-level **Process**, then open **Check DFD**. Compare with the JSON file of the function diagram. |
| The TM7 export fails | Correct the flows, properties and boundaries that the message names. The limits are 2,000 elements, 4,000 flows and 5,000,000 bytes. |
| The CVE search times out or returns few matches | Use a precise vendor, product and version. Check the connection and leave time between requests. |

To verify an installation, use Python and Node.js 20 or newer and run `python -B tests/check.py` in the directory that contains `server.py`. A successful run ends with **All checks passed.**
