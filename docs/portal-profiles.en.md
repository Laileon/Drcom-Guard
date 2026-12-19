# Portal profiles

[简体中文](portal-profiles.md) · The Chinese edition is authoritative.

The bundled `drcom-eportal` profile describes the modern login port, path, JSONP callback, method, JavaScript version, terminal type, and language. The chkstatus path and callback identify the status API. The success and failure markers, root fields, and known paths, titles, and form fields support diagnostics.

Probe reports matching, missing, and unrecognized root fields. A single valid `authloginport` can suggest `LOGIN_PORT`. The historical form path is a diagnostic clue. Independently verify the real host, port, and modern login path through official channels. Leave the interface blank to follow the default route. The transmitted MAC is twelve uppercase hexadecimal digits with no separator.

A single offline signal leaves the verdict uncertain. The client requires a verified same-portal redirect and chkstatus `result=0` together.

For a new profile, supply sanitized examples of the root fields, status response, and login request structure. Remove network and account identifiers, credentials, cookie values, session fields, and URL queries. Add reproducible offline tests and list the actual hardware validation performed.

Before sharing a redacted summary or evidence excerpts, review them manually and remove exact timestamps and round counts. [Contributing](../CONTRIBUTING.en.md)
