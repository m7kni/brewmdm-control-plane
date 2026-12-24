The `inline-*.xml` files are named result-body shapes from the existing test
corpus. Dynamic IDs and profile identifiers have fixed example values. These
are the parsable bodies; the existing `[]byte("ack")` cases deliberately remain
in the unparseable redactor tests.

| Source tests | Corpus files |
| --- | --- |
| `internal/mdm/command/handler_test.go`, `machine_test.go`, `cmd/brewmdmd/mdm_runtime_test.go` | `inline-handler-notnow.xml`, `inline-connect-idle.xml`, `inline-connect-ack.xml`, `inline-ack.xml` |
| `internal/mdm/command/postgres_integration_test.go`, `device_information_integration_test.go`, `enterprise_verification_integration_test.go` | `inline-ack.xml`, `inline-device-info.xml`, `inline-app-installing.xml`, `inline-app-installed.xml` |
| `internal/mdm/profiles/routing_integration_test.go`, `terminal_predecessor_test.go` | `inline-empty.xml`, `inline-ack.xml`, `inline-profile-empty.xml`, `inline-profile-one.xml`, `inline-profile-ddm.xml`, `inline-profile-two-ddm.xml` |
| `internal/mdm/profiles/result_observer_test.go`, `release_validation_test.go` | `inline-empty.xml`, `inline-profile-one.xml`, `inline-profile-ddm.xml` |

`plain.xml`, `security-info.xml`, `rotate.xml`, and `unlock.xml` are P-SG
redaction sentinels. `apple/` contains pinned upstream response examples and
its own source and license record.
