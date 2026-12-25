# Changelog

## [0.1.2](https://github.com/m7kni/brewmdm-control-plane/compare/v0.1.1...v0.1.2) (2026-12-25)


### Bug Fixes

* **console:** keep the cursor in device search while results load ([#128](https://github.com/m7kni/brewmdm-control-plane/issues/128)) ([ce1c387](https://github.com/m7kni/brewmdm-control-plane/commit/ce1c38703aa8ee40da465bd61909faecdb6f20d8))

## [0.1.1](https://github.com/m7kni/brewmdm-control-plane/compare/v0.1.0...v0.1.1) (2026-12-25)


### Bug Fixes

* **console:** keep every letter typed in search fields ([#115](https://github.com/m7kni/brewmdm-control-plane/issues/115)) ([395c6d8](https://github.com/m7kni/brewmdm-control-plane/commit/395c6d88a2ae0de219b88d13b517ff8c4763ab44))
* **deps:** update module github.com/dlclark/regexp2/v2 to v2.16.2 ([#117](https://github.com/m7kni/brewmdm-control-plane/issues/117)) ([5ce78ff](https://github.com/m7kni/brewmdm-control-plane/commit/5ce78ffb17594727427020f2bb7a9e1ed1113f66))
* **deps:** update module github.com/jackc/pgx/v5 to v5.14.0 ([#124](https://github.com/m7kni/brewmdm-control-plane/issues/124)) ([ad31b38](https://github.com/m7kni/brewmdm-control-plane/commit/ad31b388fef358ffd703e8658863d78deb168856))

## 0.1.0 (2026-12-24)


### Features

* **access:** require fleet-wide access to edit device scope inputs ([#41](https://github.com/m7kni/brewmdm-control-plane/issues/41)) ([065cbcc](https://github.com/m7kni/brewmdm-control-plane/commit/065cbcc6e0853f968589d69dbafb6c4e7c8cb11c))
* **console:** assign saved profiles to groups, guide iPhone enrolment and speed up compliance pages ([#42](https://github.com/m7kni/brewmdm-control-plane/issues/42)) ([812dca4](https://github.com/m7kni/brewmdm-control-plane/commit/812dca41040c306ef5d9679297c8e5b7dc64e444))
* **console:** keep visible requests, operations and device records up to date ([#68](https://github.com/m7kni/brewmdm-control-plane/issues/68)) ([da371eb](https://github.com/m7kni/brewmdm-control-plane/commit/da371eb4ccfbd91d1d04ada6711bb20b29c69ea5))
* **delivery:** follow the requester's current access for one-off device commands ([#75](https://github.com/m7kni/brewmdm-control-plane/issues/75)) ([f836745](https://github.com/m7kni/brewmdm-control-plane/commit/f836745632a6c518e3cc3a324aa3f84c0bc8c538))
* **mdm:** show verified check-in refusals on devices and in system health ([#59](https://github.com/m7kni/brewmdm-control-plane/issues/59)) ([c8f3fc3](https://github.com/m7kni/brewmdm-control-plane/commit/c8f3fc37fdf0451ec7e9fc874425f01771884cbe))


### Bug Fixes

* **agent:** distinguish busy enrolment reads and interrupted requests ([#33](https://github.com/m7kni/brewmdm-control-plane/issues/33)) ([b1108ef](https://github.com/m7kni/brewmdm-control-plane/commit/b1108efefd8e48b4e3af53425916a868a35e19cb))
* **console:** guide the first Mac from Apple push setup to enrolment ([#35](https://github.com/m7kni/brewmdm-control-plane/issues/35)) ([7b28ba6](https://github.com/m7kni/brewmdm-control-plane/commit/7b28ba611111e99659061d59128effd5f217770b))
* **console:** link overlap warnings to enrolment evidence ([#70](https://github.com/m7kni/brewmdm-control-plane/issues/70)) ([5aeaf24](https://github.com/m7kni/brewmdm-control-plane/commit/5aeaf24a5d7ed44edfd55b4399eb09fb27b4eaac))
* **console:** make Git plans easier to review ([#71](https://github.com/m7kni/brewmdm-control-plane/issues/71)) ([0569d02](https://github.com/m7kni/brewmdm-control-plane/commit/0569d02b3b8f2e3624676a0ed1db53e30ee7c5d5))
* **console:** respect server enrolment and Apple MDM availability ([#67](https://github.com/m7kni/brewmdm-control-plane/issues/67)) ([2275404](https://github.com/m7kni/brewmdm-control-plane/commit/2275404aec598cbde88e3b9908992cd4999142ef))
* **console:** say that a failed Apple Business sync is tried again ([#110](https://github.com/m7kni/brewmdm-control-plane/issues/110)) ([355f6f2](https://github.com/m7kni/brewmdm-control-plane/commit/355f6f252f176977727051084626f9a780397b58))
* **console:** speed up bulk MDM reviews ([#69](https://github.com/m7kni/brewmdm-control-plane/issues/69)) ([4da10d5](https://github.com/m7kni/brewmdm-control-plane/commit/4da10d5f62a9f7c37dcc2d7ea2b7bd878f86e179))
* **deps:** update module github.com/aws/smithy-go to v1.32.1 ([#27](https://github.com/m7kni/brewmdm-control-plane/issues/27)) ([bf1eef3](https://github.com/m7kni/brewmdm-control-plane/commit/bf1eef3785b4eb3618bfcd90baba744d83ee8933))
* **health:** flag device, sign-in and storage failures and recover after read-only failover ([#29](https://github.com/m7kni/brewmdm-control-plane/issues/29)) ([9054301](https://github.com/m7kni/brewmdm-control-plane/commit/90543018c59aca3c0e79f6989369b5232a096a8f))
* **mdm:** retry failed enrolments without delaying fleet maintenance ([#40](https://github.com/m7kni/brewmdm-control-plane/issues/40)) ([4167158](https://github.com/m7kni/brewmdm-control-plane/commit/41671589a379e178e3badf4d268f53fa24c74d90))
* **mdm:** retry interrupted ADE publication and explain a lost download ([#22](https://github.com/m7kni/brewmdm-control-plane/issues/22)) ([b5e5575](https://github.com/m7kni/brewmdm-control-plane/commit/b5e55757eaf278da1f544b2dd4b829db44f29cf1))
* **mdm:** retry rolled-back ADE browser reservations once ([#38](https://github.com/m7kni/brewmdm-control-plane/issues/38)) ([ff6644e](https://github.com/m7kni/brewmdm-control-plane/commit/ff6644e50b95749bf47c8cd07fc5b8943d46bab5))
* **mdm:** wait for settled inventory before retrying a verified package ([#65](https://github.com/m7kni/brewmdm-control-plane/issues/65)) ([cbf0da7](https://github.com/m7kni/brewmdm-control-plane/commit/cbf0da7193f35eb8ff2d5786b7023e970450986f))
* **retention:** drain busy session and advisory backlogs in bounded pages ([#57](https://github.com/m7kni/brewmdm-control-plane/issues/57)) ([505add8](https://github.com/m7kni/brewmdm-control-plane/commit/505add8fc767800ecb1e0aeef9e9334590c94640))
* reuse Go compiler caches across dependency updates ([#47](https://github.com/m7kni/brewmdm-control-plane/issues/47)) ([d5093af](https://github.com/m7kni/brewmdm-control-plane/commit/d5093af88575de819239c9fd07f2022589fd5435))
* **schema:** retire empty enrolment stores and restore log and analytics cleanup ([#32](https://github.com/m7kni/brewmdm-control-plane/issues/32)) ([67a2c19](https://github.com/m7kni/brewmdm-control-plane/commit/67a2c1995297601e67b47083d249357b66cb64de))


### Performance Improvements

* **console:** page large tables and batch Brewfile reads ([#39](https://github.com/m7kni/brewmdm-control-plane/issues/39)) ([c6486bb](https://github.com/m7kni/brewmdm-control-plane/commit/c6486bbe9e75e95fab8afab7fd09eb1c01336dd0))
* **fleet:** narrow package and group reads and correct Linux setup guidance ([#21](https://github.com/m7kni/brewmdm-control-plane/issues/21)) ([733c9cc](https://github.com/m7kni/brewmdm-control-plane/commit/733c9cc510306b8368b3d32910ea6d9a9671643f))
* **fleet:** page suggested Mac links and keep exact posture totals ([#36](https://github.com/m7kni/brewmdm-control-plane/issues/36)) ([82ea95c](https://github.com/m7kni/brewmdm-control-plane/commit/82ea95c2ffad682b3f6c1e79a21957fcc1682ca0))
* **mdm:** batch movement records for profile withdrawals ([#80](https://github.com/m7kni/brewmdm-control-plane/issues/80)) ([865cfa8](https://github.com/m7kni/brewmdm-control-plane/commit/865cfa804705e45fd563a5dade04137fe5b65866))
* **mdm:** bound the declarative maintenance sweep ([#72](https://github.com/m7kni/brewmdm-control-plane/issues/72)) ([340a1b7](https://github.com/m7kni/brewmdm-control-plane/commit/340a1b7a0882fdef523010664c8900e3b52b0c0f))
* **report:** count patch coverage in PostgreSQL and stream resolutions without sorting ([#37](https://github.com/m7kni/brewmdm-control-plane/issues/37)) ([84bd055](https://github.com/m7kni/brewmdm-control-plane/commit/84bd05553c98918bff1d91f14ce5876cc373150c))
