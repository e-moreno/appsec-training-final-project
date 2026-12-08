---
name: file-upload-review
description: Validate a Semgrep candidate on a Django file-upload path from source evidence, for its CWE (CWE-434, 22, 78, 862, 918). Use when deciding whether upload candidates are supported, rejected or unresolved.
metadata:
  owner: e-moreno (verification stage)
---

# File upload review

Decide one candidate at a time, for the CWE it carries. Cite a line for each conclusion; a conclusion
without a line you read is not evidence.

## 1. Trace the input

- **Entry.** Which route and view reach the code? Which authentication or authorization runs first? An
  upload behind `login_required` is still in scope; it is a prerequisite, not a control.
- **Who controls the value.** Follow the name, extension, content or URL from the request
  (`request.FILES[...].name`, a form field, `request.POST`, a URL) to the line the candidate points at.
  A value the server generates (`uuid4()`, a database ID) is not client-controlled.

## 2. Check the controls that would stop it

| CWE | Effective control | Not a control |
| --- | --- | --- |
| CWE-434 | extension or content allow-list; `FileExtensionValidator`; content check (magic bytes, Pillow `verify()`) before storing | extension denylist; client or remote `Content-Type`; `form.is_valid()` on a `FileField` without validators; checks after storing |
| CWE-22 | `os.path.basename`, a generated name, or a check that the resolved path stays in the upload directory | joining into a fixed directory (an absolute or `../` name escapes it) |
| CWE-78 | no shell (`subprocess` with an argument list), or `shlex.quote` on every interpolated value | string concatenation into `os.system`, `subprocess(..., shell=True)` |
| CWE-862 | the serving route applies the same ownership or membership check as the application's own download view | `static(settings.MEDIA_URL, ...)` or a web-server alias with no check |
| CWE-918 | host and scheme allow-list before fetching; no redirects to internal hosts | a check on the response (for example its `Content-Type`) after the request was already sent |

## 3. Decide

- **supported**: client-controlled input reaches the candidate's sink and no effective control runs on
  the way. Cite the entry line, the candidate line and the sink.
- **rejected**: an effective control from the table, a server-generated value, or an unreachable path.
  Cite it.
- **unresolved**: a file you needed could not be read. Name it.

## 4. Impact (for the explanation, not the decision)

State only what the cited code supports: for example stored XSS when an `.html` or `.svg` upload is
served inline from the application's origin. Claim code execution only if the evidence shows an
executable location or a command sink.
