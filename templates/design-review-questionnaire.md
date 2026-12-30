# Upload feature design review questionnaire

Fill this in before building. Short answers are fine. "Not decided" is a valid answer and becomes an action item.

Feature:
Owner:
Reviewer:
Date:

## 1. What the feature accepts

| Question | Answer |
| --- | --- |
| What does the user upload, in their words? | |
| Which formats exactly (allowlist)? | |
| Largest file you need to accept? | |
| Expected uploads per user per day, per tenant per day? | |
| Who can upload (roles, anonymous)? | |
| Are archives accepted? Why? | |
| Are SVG, HTML, or XML accepted? Why? | |

## 2. Intake path

| Question | Answer |
| --- | --- |
| Direct to storage with presigned URLs, or through the app? | |
| Where is the body size limit set? | |
| Presigned URL expiry and conditions (key, size, type)? | |
| How does the server confirm an upload happened? | |
| How is the type detected? | |

## 3. Storage

| Question | Answer |
| --- | --- |
| Buckets or containers used, and which is quarantine? | |
| Object key format? Any user input in it? | |
| Which roles can read and write each bucket? | |
| Encryption key and who can use it? | |

## 4. Processing

| Question | Answer |
| --- | --- |
| Which libraries or tools touch the file (image, PDF, Office, OCR, archive)? | |
| Where do they run? Same process as the app? | |
| Network access from the worker? | |
| Time, memory, and output limits? | |
| What happens on failure? | |

## 5. Scanning

| Question | Answer |
| --- | --- |
| Engine and update frequency? | |
| What blocks access until the verdict? | |
| How do timeouts, oversized, and encrypted files end up? | |
| What happens to infected files and who is notified? | |

## 6. Download and sharing

| Question | Answer |
| --- | --- |
| Which domain serves the files? | |
| Inline or attachment, and for which types? | |
| Headers set (nosniff, CSP sandbox, Content-Disposition)? | |
| Authorization check location and tenant scoping? | |
| Download URL lifetime? | |
| Share links: format, expiry, revocation? | |
| CDN caching rules? | |

## 7. Logging and retention

| Question | Answer |
| --- | --- |
| Which lifecycle events are logged? | |
| Are signed URLs stripped from logs? | |
| Alerts configured? | |
| Retention per object class? | |
| What deletion removes (originals, derivatives, caches, versions)? | |

## 8. If the worst happens

- A converter or decoder is compromised. What can it reach?
- A presigned URL leaks. What can the holder do, and for how long?
- A user uploads a file that renders as HTML. Where does it render?
- The scanner is down for six hours. What happens to uploads?

## Outcome

- [ ] Approved
- [ ] Approved with actions (list below)
- [ ] Needs another review

Actions:
