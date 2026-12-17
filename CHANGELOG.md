# Changelog

## [0.6.5](https://github.com/seuros/blackship/compare/blackship-v0.6.4...blackship-v0.6.5) (2026-12-17)


### Bug Fixes

* **deps:** rama 0.5 in place of ureq, mcp-host 0.39 ([#53](https://github.com/seuros/blackship/issues/53)) ([b5faf89](https://github.com/seuros/blackship/commit/b5faf8977d19d22bbe3425ea55955f31ed64ac49))

## [0.6.4](https://github.com/seuros/blackship/compare/blackship-v0.6.3...blackship-v0.6.4) (2026-11-26)


### Bug Fixes

* **deps:** the machines family, jiff 1.0, nix 0.32 and mcp-host 0.28 ([36b7ffa](https://github.com/seuros/blackship/commit/36b7ffa1665bbe6f36876a5b25506884d55d50b0))

## [0.6.3](https://github.com/seuros/blackship/compare/blackship-v0.6.2...blackship-v0.6.3) (2026-11-22)


### Features

* **host:** report the storage preflight verdict under zfs.storage_preflight ([960fb9f](https://github.com/seuros/blackship/commit/960fb9f6ff36bedbbdd08fd8ff95d534a5f6d56d))
* **preflight:** judge the configured zpool before space-consuming work ([17f5bbc](https://github.com/seuros/blackship/commit/17f5bbcefb9b00262bc202532ac2c35fe9f408d5))
* **preflight:** refuse to spend a bad pool on bootstrap, build, provision and migrate ([b0b7303](https://github.com/seuros/blackship/commit/b0b7303c7a98935cd9eda6212872bd71b1577b12))


### Bug Fixes

* **network:** reconcile existing bridge gateways ([#50](https://github.com/seuros/blackship/issues/50)) ([ac88952](https://github.com/seuros/blackship/commit/ac889522969d10bb3519b20130c76e244673390c))

## [0.6.2](https://github.com/seuros/blackship/compare/blackship-v0.6.1...blackship-v0.6.2) (2026-11-20)


### Bug Fixes

* **eva:** require restart for SysV namespace changes ([#46](https://github.com/seuros/blackship/issues/46)) ([ea87eac](https://github.com/seuros/blackship/commit/ea87eace42d6c1ddbdac7d47a8b42c12c94387a5))
* **gc:** retain the jail root storage mount ([#48](https://github.com/seuros/blackship/issues/48)) ([37d2b81](https://github.com/seuros/blackship/commit/37d2b81a619bae136c8c03287aa74e68ea1a1082))
* **jail:** normalize symbolic SysV namespace values ([#47](https://github.com/seuros/blackship/issues/47)) ([6233965](https://github.com/seuros/blackship/commit/6233965ef839b0217faca11e031f9a05407a8f91))

## [0.6.1](https://github.com/seuros/blackship/compare/blackship-v0.6.0...blackship-v0.6.1) (2026-11-20)


### Bug Fixes

* **cli:** exit quietly when stdout closes early instead of panicking ([f9046df](https://github.com/seuros/blackship/commit/f9046df0519972e62fadf88f8229dd257fbf91bf))

## [0.6.0](https://github.com/seuros/blackship/compare/blackship-v0.5.1...blackship-v0.6.0) (2026-11-20)


### Features

* **migrate:** refuse to fence over a copy the source outgrew since the snapshot ([09a0081](https://github.com/seuros/blackship/commit/09a008193b8f79bd8756a0433e4a6fc5d8fcf0c9))
* **migrate:** retry a parked rollback and record in-flight steps with reconcile ([d57c96f](https://github.com/seuros/blackship/commit/d57c96f7c447998fe784c8061c7d62b108590519))
* **migrate:** run the transfer as a recorded saga with --resume and --abort ([1fe6bf7](https://github.com/seuros/blackship/commit/1fe6bf71e8b69a8dfddfe81686b246dd204e517f))


### Bug Fixes

* **migrate:** drop the lock file with a settled record, rolled back or not ([24f5f80](https://github.com/seuros/blackship/commit/24f5f80e102574e892b1b02846fe49076e5043da))
* **migrate:** exit 0 when a resume or abort settles the record ([81a7f5e](https://github.com/seuros/blackship/commit/81a7f5e3b89ddca02bb8c1daba582a1220069bca))


### Miscellaneous Chores

* release 0.6.0 ([09ba7f8](https://github.com/seuros/blackship/commit/09ba7f8f437872bc90b022119a0f46b364c4e81c))

## [0.5.1](https://github.com/seuros/blackship/compare/blackship-v0.5.0...blackship-v0.5.1) (2026-11-19)


### Features

* **armada:** activate read-only manifest volumes ([#41](https://github.com/seuros/blackship/issues/41)) ([c1496c3](https://github.com/seuros/blackship/commit/c1496c3d1e9b6af0192cd293b3bed435b2272db9))
* merge repeated global config files ([#42](https://github.com/seuros/blackship/issues/42)) ([0734c46](https://github.com/seuros/blackship/commit/0734c46e617b523dbd05117168ae7b0151e0cc62))


### Bug Fixes

* **armada:** keep manifest volumes from blocking teardown and leaking on gc ([b66afa0](https://github.com/seuros/blackship/commit/b66afa0904179910e95a8661e115810381286efa))
* **config:** name the offending file in merge errors ([82434c2](https://github.com/seuros/blackship/commit/82434c251a6e634556ccbaeaceabb722de924d37))

## [0.5.0](https://github.com/seuros/blackship/compare/blackship-v0.4.2...blackship-v0.5.0) (2026-11-15)


### Features

* **ui:** placeholder web UI served by rama with a Datastar patch stream ([d093d24](https://github.com/seuros/blackship/commit/d093d24038f7349b01ba93a8968f51efba3fc32b))


### Bug Fixes

* **armada:** build through the shared ZFS-aware image path ([1bcc6c5](https://github.com/seuros/blackship/commit/1bcc6c5ae9702e9e5b4a643ff814d745cf88a3d2)), closes [#40](https://github.com/seuros/blackship/issues/40)
* **armada:** config --show JSON no longer serializes the whole config ([52f4cb4](https://github.com/seuros/blackship/commit/52f4cb4a59d995186b8c35dd0c77b158a7c69fe1))
* **autostart:** supervise --autostart is start-only; reconcile survives stop errors ([dfebe2c](https://github.com/seuros/blackship/commit/dfebe2cddfbf70109223f4ef95a0c8a07aa26b18))
* **capabilities:** exhaustive mutates(), no dead rows, drift tests independent of the kernel ([39fa7b9](https://github.com/seuros/blackship/commit/39fa7b9bc33224d759afbcf15db87fa345495d23))
* **console:** launch a login shell ([#39](https://github.com/seuros/blackship/issues/39)) ([142e514](https://github.com/seuros/blackship/commit/142e5146adb8a334d4fa9e19a232e7cd17b5b2c0))
* **gc:** say when a stray dataset was migrated, and where ([fa305c3](https://github.com/seuros/blackship/commit/fa305c3aa69b2e74a9545600f9b50aae04d9137f))
* **migrate:** print the destination's real mountpoint, not a guessed layout ([b94000a](https://github.com/seuros/blackship/commit/b94000aa99f9b52359a547e3cc26dd3f0921424a))
* **output:** capture tests tolerate other threads printing to fd 1; clippy nits ([ff3684a](https://github.com/seuros/blackship/commit/ff3684ac7cfd3a7ed6ea086d22b6facc33ec6700))
* **output:** capture tests use a descriptor of their own instead of the harness's fd 1 ([27a8db7](https://github.com/seuros/blackship/commit/27a8db7cc6c130ffd631d81a8873fc305d0984ae))
* **output:** capture_stdout keeps its output when the operation fails ([2bdf703](https://github.com/seuros/blackship/commit/2bdf703f21dc155a10f0d0c1b56a044f856b11e5))
* **ps:** clear health snapshots on stop, rm, cleanup and gc; one-shot health keeps a settled record ([86a3849](https://github.com/seuros/blackship/commit/86a384922fd3dd5c06983300d3e53f25c0594a1f))
* **ps:** say so when a dependency cycle hides the autostart set ([98252d1](https://github.com/seuros/blackship/commit/98252d1d3884f510a01ac0635b380233f2b668b4))
* **sickbay:** follow the jail's JID across restarts ([2b446d9](https://github.com/seuros/blackship/commit/2b446d937865804ad22f8367a064f7a905b31788))


### Miscellaneous Chores

* release 0.5.0 ([6497260](https://github.com/seuros/blackship/commit/649726068bdaa842cbbe163b42290dc51335098c))

## [0.4.2](https://github.com/seuros/blackship/compare/blackship-v0.4.1...blackship-v0.4.2) (2026-11-13)


### Features

* **autostart:** project autostart tag reconciliation ([#36](https://github.com/seuros/blackship/issues/36)) ([23cd1d2](https://github.com/seuros/blackship/commit/23cd1d21793ea9d90e02ff41bee2d80c7182e543))
* **cli:** expose machine-readable command capabilities ([#35](https://github.com/seuros/blackship/issues/35)) ([55bc8bd](https://github.com/seuros/blackship/commit/55bc8bda761a8869608440c6ee8287e86f04440c))
* **cli:** JSON output for Armada commands ([#34](https://github.com/seuros/blackship/issues/34)) ([e3817a1](https://github.com/seuros/blackship/commit/e3817a18ffe0af9b672578051cd05c4b14988077))
* **jail:** model jail lifecycle and health as one harel-machines chart ([9ea1df5](https://github.com/seuros/blackship/commit/9ea1df5b104cbaea53f65911132ad3c95b927b45))
* **migrate:** fence the source after a successful migration ([925e7d2](https://github.com/seuros/blackship/commit/925e7d299cff91f8792c6383f99e4dae3fda2cdb))
* **ps:** health summaries in ps --host ([#37](https://github.com/seuros/blackship/issues/37)) ([4bddc63](https://github.com/seuros/blackship/commit/4bddc639f1542515a1ec68dd4a404edd4a141bee))
* **sickbay:** adaptive bound on health-check concurrency via shed-machines ([ee625a0](https://github.com/seuros/blackship/commit/ee625a0eeee2e03987753828b367277fc2b80679))
* **sickbay:** phi-accrual suspicion via suspect-machines ([907d3be](https://github.com/seuros/blackship/commit/907d3be1fc1681ec8df87434bf7415338dca9223))


### Bug Fixes

* **container:** close inherited directory fds before jail_attach ([b631641](https://github.com/seuros/blackship/commit/b6316413fb7128596f032712181223f32363a3bf))
* **gc:** claim a dataset an earlier run left behind ([0409344](https://github.com/seuros/blackship/commit/04093444d13d014d39101f7f6e6a1962d466bc4a))
* **gc:** reclaim a bridge blackship created once nothing uses it ([625613e](https://github.com/seuros/blackship/commit/625613e66cf0e0ed42630e71752bd0ad68556332))
* **migrate:** send a cloned jail as a full stream ([36e4827](https://github.com/seuros/blackship/commit/36e4827ba00e499019695acb530a926479d9afff))
* **warden:** a stop from another process is not a failure ([06a64ba](https://github.com/seuros/blackship/commit/06a64ba6e963c4a91571d857e021eacf25e9b2e4))
* **zfs:** init no longer rewrites a shared parent mountpoint ([847f2ee](https://github.com/seuros/blackship/commit/847f2ee0a73bd96c7b142dca46706f81c39c0859))

## [0.4.1](https://github.com/seuros/blackship/compare/blackship-v0.4.0...blackship-v0.4.1) (2026-11-11)


### Features

* **cli:** add host-wide ps inventory ([#30](https://github.com/seuros/blackship/issues/30)) ([7c2eaae](https://github.com/seuros/blackship/commit/7c2eaae83ba6032bb51a7882ef6f720ac0681007))
* **cli:** expose the host planning profile ([#31](https://github.com/seuros/blackship/issues/31)) ([6541d3b](https://github.com/seuros/blackship/commit/6541d3b896e8b6c5bc4938e718b0309b5f4eb784))

## [0.4.0](https://github.com/seuros/blackship/compare/blackship-v0.3.1...blackship-v0.4.0) (2026-11-09)


### Features

* **check:** warn on jail releases not bootstrapped ([d8cf387](https://github.com/seuros/blackship/commit/d8cf3872935883da1c8f030563ca347b6c81d41e))
* **mcp:** blackship:///host resource replaces host_facts ([bef0857](https://github.com/seuros/blackship/commit/bef0857b6c786318e3e6e9fffac447bcc0517972))
* **mcp:** serve Streamable HTTP with --listen ([8502a45](https://github.com/seuros/blackship/commit/8502a453a749c4987475d02e1f912d292c47ac3a))


### Bug Fixes

* **cp:** accept short jail names ([282a186](https://github.com/seuros/blackship/commit/282a186513648285f7405a79f9bb39a70321b311))
* **eva:** detect address drift on vnet jails ([009ae94](https://github.com/seuros/blackship/commit/009ae94a6a0a84b28873493bb8f97f8ae6aaeeb3))
* **eva:** skip rctl rules the kernel already holds ([f6b0351](https://github.com/seuros/blackship/commit/f6b0351a479edce43f4c9d2d2c3b314d874ce95b))
* **export:** archive with bsdtar ([42de971](https://github.com/seuros/blackship/commit/42de971ac8a238acb0ca2b8f628b238c50028e34))
* **health:** run checks in one-shot mode ([04ef3a2](https://github.com/seuros/blackship/commit/04ef3a2fb447451d7a8a812f9d84dab16c4a84bb))
* **jailfile:** reject unknown TOML keys ([2df7061](https://github.com/seuros/blackship/commit/2df70614de17050d33d44e444d9988d6593f8eb0))
* **network:** treat ip_cidr as the jail's static address ([17f6fda](https://github.com/seuros/blackship/commit/17f6fdae05d7d132fabb32b97df14a67dc18c348))
* **rm:** fail on jails it did not remove ([d744bda](https://github.com/seuros/blackship/commit/d744bda93b3b00e2095920f3fa9a08da88b4a1de))


### Miscellaneous Chores

* release 0.4.0 ([7ca6a8c](https://github.com/seuros/blackship/commit/7ca6a8c899f18c8434fe6694c665fd398dd3a991))

## [0.3.1](https://github.com/seuros/blackship/compare/blackship-v0.3.0...blackship-v0.3.1) (2026-11-09)


### Bug Fixes

* **armada:** merge config files at the TOML level ([7f6b948](https://github.com/seuros/blackship/commit/7f6b94896aff3fd4a45dd1550cac0218830a8e1f))
* **build:** resolve destinations the way the jail sees them ([0b4d762](https://github.com/seuros/blackship/commit/0b4d762d454a644383427a40d1e33648396ae55c))
* **cli:** escalate for build, armada build, logs and gc ([69dfd07](https://github.com/seuros/blackship/commit/69dfd075366ff2166b6ea119af21c7dbdb03cf6b))
* **lifecycle:** skip jails already in the target state ([94486c3](https://github.com/seuros/blackship/commit/94486c3a07c2252c722ccb2c5f0bb86b52c83f47))
* **manifest:** derive the project name from the canonical config dir ([5914486](https://github.com/seuros/blackship/commit/5914486913aabc82541b1aa52b1fd42ea72d56f9))
* **pf:** evaluate the blackship anchor and its drain sub-anchors ([0960a96](https://github.com/seuros/blackship/commit/0960a96948b1faf9701fe1579d1805752724ea7f))
* **pf:** match bind-address forwards on the destination ([a723e1f](https://github.com/seuros/blackship/commit/a723e1fcdca43099a92823ccc02da88f3aba8380))
* **pf:** treat a loaded but disabled PF as off ([d5f4740](https://github.com/seuros/blackship/commit/d5f4740e4672914b47a561c3a00c8e1a524cf6d9))
* **releases:** delete through the ZFS-aware library call ([9b494fb](https://github.com/seuros/blackship/commit/9b494fbe0ae240b3431d98747ebdddd77d936d7c))

## [0.3.0](https://github.com/seuros/blackship/compare/blackship-v0.2.1...blackship-v0.3.0) (2026-11-09)


### Features

* **cli:** add capabilities discovery ([#24](https://github.com/seuros/blackship/issues/24)) ([977fee9](https://github.com/seuros/blackship/commit/977fee9546a1d5d82ef8440563bd93135a5c5e03))
* **cli:** add privilege escalation controls ([#19](https://github.com/seuros/blackship/issues/19)) ([829f8c4](https://github.com/seuros/blackship/commit/829f8c4e5dce72abf8c92dd034d38556e37baf2f))
* **cli:** add structured lifecycle plans ([#23](https://github.com/seuros/blackship/issues/23)) ([4b106a4](https://github.com/seuros/blackship/commit/4b106a4aef73b4d8a07c79910759350ea5867d6d))
* **cli:** extend structured read-only output ([#22](https://github.com/seuros/blackship/issues/22)) ([017d9dc](https://github.com/seuros/blackship/commit/017d9dcb53205a7ca1746aa8f3e3de2571d810dd))
* **container:** allow_chflags for baking images with pkgbase ([3bb9d40](https://github.com/seuros/blackship/commit/3bb9d405825345a3eb79aebc6e6fc11983d24ed4))
* **container:** hand a container over to another owner ([cd12ef2](https://github.com/seuros/blackship/commit/cd12ef20128e44a7b8ead854122e8bb966b8eecd))
* **container:** nosuid and noexec for nullfs mounts ([8a1050a](https://github.com/seuros/blackship/commit/8a1050a76ed145621b5a13921192ab5514a7f819))


### Bug Fixes

* **build:** support FreeBSD 15.1 jail headers ([#21](https://github.com/seuros/blackship/issues/21)) ([2417759](https://github.com/seuros/blackship/commit/241775956b7aee66ffbc7fd6d3281e484efd7d87))
* **container:** give VNET containers a resolver ([80724f5](https://github.com/seuros/blackship/commit/80724f52ded46cd264fabf8496b4c70c13ccd7e7))
* **container:** reap a timed-out command before sweeping its jail ([025ff3a](https://github.com/seuros/blackship/commit/025ff3acce62d6d4ac60b944a605962ed9ced7ca))
* **rctl:** NUL-terminate rule strings and expand size suffixes ([c506956](https://github.com/seuros/blackship/commit/c506956f7143052b5d2d4faf845e30b442291986))


### Miscellaneous Chores

* release 0.3.0 ([d2b6ab7](https://github.com/seuros/blackship/commit/d2b6ab71ec0d17ed0700398d1f23f92920e88e01))

## [0.2.1](https://github.com/seuros/blackship/compare/blackship-v0.2.0...blackship-v0.2.1) (2026-11-09)


### Features

* **cli:** add machine-readable output contract ([#18](https://github.com/seuros/blackship/issues/18)) ([b037e53](https://github.com/seuros/blackship/commit/b037e53b469b679af8818906450849767d574068))
* **lib:** public library API for ephemeral containers, releases and images ([b703f6c](https://github.com/seuros/blackship/commit/b703f6cba12ecbcf3d844eb006c7b65415b38ae7))
* **network:** add shared jail network option ([935f9e0](https://github.com/seuros/blackship/commit/935f9e0ff93507b2d5beb5a7b0bdf07ac6b4f5dc))
* **privilege:** support mdo escalation ([#17](https://github.com/seuros/blackship/issues/17)) ([0ecfe9c](https://github.com/seuros/blackship/commit/0ecfe9cf48a5bec21262e17f605897024b7289e2))


### Bug Fixes

* **cli:** mdo escalation resets the caller's environment; lint [#18](https://github.com/seuros/blackship/issues/18) ([5b82e02](https://github.com/seuros/blackship/commit/5b82e0284c72a88005b9337a93557b2a9c4ba1f6))

## [0.2.0](https://github.com/seuros/blackship/compare/blackship-v0.1.9...blackship-v0.2.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* **scope:** scope records written by 0.1.9 and earlier no longer load.

### Features

* **mcp:** stdio server for authoring and validating jail configuration ([1cf3745](https://github.com/seuros/blackship/commit/1cf3745686f1391a56b1f0e6b1a307566e4aae58))
* retire the dead code by wiring up the features it belonged to ([8bd0d90](https://github.com/seuros/blackship/commit/8bd0d901d0fe6a0c1edd9675d95e11ded6295a73))
* **scope:** drive supervision and scope records with state-machines ([4f14403](https://github.com/seuros/blackship/commit/4f14403a171b17b90f51acba285de053855db59c))
* **scope:** durable jail lifecycle, orphan GC, QoS phases, drain, OTLP ([dab8fdc](https://github.com/seuros/blackship/commit/dab8fdc51ae157382c4357ae22cf155bfcf09e64))


### Bug Fixes

* **build:** honour --dry-run when the base release is absent ([dc4a801](https://github.com/seuros/blackship/commit/dc4a801cc949124a5d5d7eb8bfe88efff3b499bf))
* **build:** show LABEL key and value in template inspect ([c3fe4f8](https://github.com/seuros/blackship/commit/c3fe4f8860d2f75acb1921cdd14e6cc4f0012c80))


### Performance Improvements

* stop allocating on paths that discard the allocation ([7003a5d](https://github.com/seuros/blackship/commit/7003a5d9ae5a8daa824c6a83a50c8566975cfd5f))

## [0.1.9](https://github.com/seuros/blackship/compare/blackship-v0.1.8...blackship-v0.1.9) (2026-09-11)


### Features

* **eva:** hot-update running jails via jail_set(JAIL_UPDATE) ([824194c](https://github.com/seuros/blackship/commit/824194c1ab0f9e19c64c98fad2326089ca072930))
* **jail:** reserved params from sys/jail.h JAIL_PARAM constants ([dc23dc9](https://github.com/seuros/blackship/commit/dc23dc9629ffb25c1132bfbe42f4885459dae148))

## [0.1.8](https://github.com/seuros/blackship/compare/blackship-v0.1.7...blackship-v0.1.8) (2026-09-04)


### Features

* add Docker-style run, cp, and rm commands ([#5](https://github.com/seuros/blackship/issues/5)) ([df3208f](https://github.com/seuros/blackship/commit/df3208f4ea3fc8136bc5223d943f5e8e623dd78a))
* add FreeBSD ports, init command, and armada orchestration ([2e57ac2](https://github.com/seuros/blackship/commit/2e57ac220b8d0613fcadcc7016c91afa73abde27))
* add FreeBSD ports, init command, and armada orchestration ([2971c99](https://github.com/seuros/blackship/commit/2971c99834ff2e0903692a78d4e4309d24c8a7f9))
* initial release - FreeBSD jail manager with state machine control ([5e3760d](https://github.com/seuros/blackship/commit/5e3760dc1af3e37a75643ec5cd952d6776468c66))
* netgraph VNET backend, ZFS clone provisioning, foreign imports, and hardening ([674c6ce](https://github.com/seuros/blackship/commit/674c6cefd6e61569bead37eea8b85e55f5f3bde0))
* restrict compilation to FreeBSD only ([890593e](https://github.com/seuros/blackship/commit/890593ea1789290c84b2f913dd3509bdf0750271))
* use XDG-compliant user directories as default paths ([#7](https://github.com/seuros/blackship/issues/7)) ([e09d4f2](https://github.com/seuros/blackship/commit/e09d4f27268b70a09cf99d8cc5cec1ce2dfa3a73))


### Bug Fixes

* **armada:** honor --build/--no-build on armada up ([f9db541](https://github.com/seuros/blackship/commit/f9db5416cc5630d85da74a847dc6a6572853c14e))
* persist networks and auto-escalate privileged commands ([dc27aca](https://github.com/seuros/blackship/commit/dc27aca50bf8bddf8ced3d38c845b567461ddaac))
* **proc:** share host-command runner, stop masking exec failures ([59ed065](https://github.com/seuros/blackship/commit/59ed065ce6ab1f2b5c3eec241731c035c0cd5920))
* stabilize vnet runtime state and cleanup ([5faa1f5](https://github.com/seuros/blackship/commit/5faa1f5135dc34106dc5aab1c547e769c45f23f9))
* **supply:** fail fast on non-retryable statuses, dedupe probe retry loop ([d57c8ab](https://github.com/seuros/blackship/commit/d57c8ab5b4456ce5bdc92c3c630cca2f5bfbe1ef))
* use jiff for wall-clock timestamps ([443168d](https://github.com/seuros/blackship/commit/443168de511530ce42984737304e1a3d5d0af13a))

## [0.1.7](https://github.com/seuros/blackship/compare/blackship-v0.1.6...blackship-v0.1.7) (2026-09-04)


### Bug Fixes

* **armada:** honor --build/--no-build on armada up ([bf6fed3](https://github.com/seuros/blackship/commit/bf6fed36c90765c07086ff88b5d7bed361e551a6))
* **proc:** share host-command runner, stop masking exec failures ([e39df0c](https://github.com/seuros/blackship/commit/e39df0cf88a23332ac739c452cee16decf7375a5))
* **supply:** fail fast on non-retryable statuses, dedupe probe retry loop ([69818cd](https://github.com/seuros/blackship/commit/69818cd90f2794825082660d937e4cf8166e520c))

## [0.1.6](https://github.com/seuros/blackship/compare/blackship-v0.1.5...blackship-v0.1.6) (2026-08-09)


### Features

* netgraph VNET backend, ZFS clone provisioning, foreign imports, and hardening ([0163357](https://github.com/seuros/blackship/commit/01633572a5f0f369acd2e984ab1e554902012011))

## [0.1.5](https://github.com/seuros/blackship/compare/blackship-v0.1.4...blackship-v0.1.5) (2026-05-01)


### Bug Fixes

* persist networks and auto-escalate privileged commands ([e562cc2](https://github.com/seuros/blackship/commit/e562cc20e65d77d6cd1515884dcfc1809073cec5))
* stabilize vnet runtime state and cleanup ([0bb8dca](https://github.com/seuros/blackship/commit/0bb8dca635b3fcb0934f178f99845fd5fb48bf9d))
* use jiff for wall-clock timestamps ([8033207](https://github.com/seuros/blackship/commit/8033207c446ac3217bb85fb5b59ca09427cf830e))

## [0.1.4](https://github.com/seuros/blackship/compare/blackship-v0.1.3...blackship-v0.1.4) (2026-01-25)


### Features

* add Docker-style run, cp, and rm commands ([#5](https://github.com/seuros/blackship/issues/5)) ([96fb395](https://github.com/seuros/blackship/commit/96fb395fc6a25e38612ae81c6897b71a97cff951))
* use XDG-compliant user directories as default paths ([#7](https://github.com/seuros/blackship/issues/7)) ([cd3f5a3](https://github.com/seuros/blackship/commit/cd3f5a3c569bc07b51a08d5ceea13ce2e3232d91))

## [0.1.3](https://github.com/seuros/blackship/compare/blackship-v0.1.2...blackship-v0.1.3) (2026-01-02)


### Features

* add FreeBSD ports, init command, and armada orchestration ([11b8833](https://github.com/seuros/blackship/commit/11b88333fb49a7bf2a34bdf4e78d9ac2076de09b))
* add FreeBSD ports, init command, and armada orchestration ([9f60244](https://github.com/seuros/blackship/commit/9f60244a5a6bd79b953ebb14a22c8f2f9b26512c))
* initial release - FreeBSD jail manager with state machine control ([5e3760d](https://github.com/seuros/blackship/commit/5e3760dc1af3e37a75643ec5cd952d6776468c66))
* restrict compilation to FreeBSD only ([d482182](https://github.com/seuros/blackship/commit/d48218209c20072b3fcd57de3d38cfd34d5a49cb))

## [0.1.2](https://github.com/seuros/blackship/compare/blackship-v0.1.1...blackship-v0.1.2) (2026-01-02)


### Features

* add FreeBSD ports, init command, and armada orchestration ([11b8833](https://github.com/seuros/blackship/commit/11b88333fb49a7bf2a34bdf4e78d9ac2076de09b))
* add FreeBSD ports, init command, and armada orchestration ([9f60244](https://github.com/seuros/blackship/commit/9f60244a5a6bd79b953ebb14a22c8f2f9b26512c))
* restrict compilation to FreeBSD only ([d482182](https://github.com/seuros/blackship/commit/d48218209c20072b3fcd57de3d38cfd34d5a49cb))

## [0.1.1](https://github.com/seuros/blackship/compare/blackship-v0.1.0...blackship-v0.1.1) (2025-12-28)


### Features

* initial release - FreeBSD jail manager with state machine control ([5e3760d](https://github.com/seuros/blackship/commit/5e3760dc1af3e37a75643ec5cd952d6776468c66))
