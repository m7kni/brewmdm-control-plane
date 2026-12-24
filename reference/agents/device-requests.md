# Owner API header contracts

Each of these fails as a bare 400 or 401:

- every owner route needs `X-CSRF-Token` equal to the `__Host-brewmdm-csrf` cookie, **GET included**;
- the enrolment claim list route rejects any `Content-Type` header;
- enrolment routes require an `Idempotency-Key` of at least 16 characters; owner endpoint-update
  routes reject `Idempotency-Key`.

## iOS Settings issued-rights trap

The pinned Apple metadata requires **both** `AllowSettings` and
`AllowQueryNetworkInformation` for the `DataRoaming` and `PersonalHotspot` Settings items.
Checking only the Settings root right or generated key-support metadata is insufficient: the
generated PersonalHotspot support entry currently omits the extra Network Information right.
The Settings producer checks both against persisted issued rights in `settings.Eligible`
(`internal/mdm/settings`), which the route and the enrolment read share; keep any new
Settings item on that one check rather than the generated metadata alone.
