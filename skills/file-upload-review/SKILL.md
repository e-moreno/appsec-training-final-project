---
name: file-upload-review
description: Decide whether a Django file-upload path is an unrestricted file upload (CWE-434) from source evidence. Use when verifying upload candidates.
metadata:
  status: draft
  owner: TBD (verification stage)
---

# File upload review (draft)

Work through the checks in order and cite a line for each conclusion.

1. **Reachability.** Which route reaches the code, and which authentication or authorization runs first?
   An upload behind `login_required` is still in scope; record the prerequisite.
2. **Who controls the stored name.** The client (uploaded file name, a form field, a URL) or the server
   (for example `uuid4()`). Trace the name from the request to the path that is written.
3. **Type restriction.** Look for an extension allow-list, a content check (magic bytes, Pillow `verify()`)
   or `FileExtensionValidator`. These are **not** effective restrictions:
   - a denylist of extensions,
   - a `Content-Type` sent by the client or by a server the client chooses,
   - `form.is_valid()` on a `FileField` without validators.
4. **Storage and serving.** Is the file written inside a directory the application serves (for example
   `static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)`)? With which `Content-Type` and
   `Content-Disposition` is it served?
5. **Name safety.** Can the name contain path separators or `..` (CWE-22)? Is it used in a shell command
   (CWE-78)? Record these as related observations, not as the upload finding.
6. **Impact.** State only what the cited code supports, for example stored XSS from an `.html` or `.svg`
   file served from the application's origin. Claim code execution only if the evidence shows an
   executable location.

**Supported** requires (2) client control, (3) no effective restriction and (4) a retrievable location,
each with a cited line. Anything weaker is **unresolved**, naming the missing evidence. **Rejected**
requires a cited effective restriction or proof the path is unreachable.

TODO (owner): add a Django reference for FileField validators, storage backends and safe serving.
