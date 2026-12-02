# Changelog

All notable changes to `scanner-guard-agent` will be documented in this file.

## 2.23.1 - 2026-12-02

### Changelog

* 5d191c1fee50f2e577c28f167bf1c721e5bf3323: Merge pull request #52 from jeffersongoncalves/fix/say-why-no-self-update (@jeffersongoncalves)
* f1ebe8a402f46c1dab0dbd66a44412ad63aac5d2: Update CHANGELOG (@github-actions[bot])
* f7271b368f9d52c003aeef3db305f2d2f8e755bd: fix: say in the panel why an agent can't update itself (@jeffersongoncalves)

## 2.23.0 - 2026-12-02

### Changelog

* 76eaf840bc86fdbb8de91f1a5700cb62e5652f84: Merge pull request #51 from jeffersongoncalves/feat/docker-containers (@jeffersongoncalves)
* e95f640e54658f94b2f17df8c14c48f88d94bf73: Update CHANGELOG (@github-actions[bot])
* 5b66c70fe2e8002f03cadf5994bf4ff6a9a8bab2: feat(snapshot): send the docker containers, and leave the container bridges out of the IPs (@jeffersongoncalves)

## 2.22.2 - 2026-12-01

### Changelog

* cee3ce5e9192cdc5890517f6213c0cccbe0f0bed: Merge pull request #50 from jeffersongoncalves/fix/review-386-ranges (@jeffersongoncalves)
* e76ffdb31d210a239516337de4e4c9990ad11c3c: Update CHANGELOG (@github-actions[bot])
* 49c625134951ab8605edd8eec53a709cfb758506: fix: keep the ranges map in step with the chain, build 386 with softfloat (@jeffersongoncalves)

## 2.22.1 - 2026-12-01

### Changelog

* 3c73ac4aa139d53cb5bb9ab0670d195f1399a2c4: Merge pull request #49 from jeffersongoncalves/fix/nft05-batches (@jeffersongoncalves)
* 3bd80f388cfcef5e566ab8c9fee342b09d085682: Update CHANGELOG (@github-actions[bot])
* 82e2ee0a5ff080b4d087303f0b6e31266879fb4f: fix: create the nftables table and the ranges chain in separate batches on nft 0.5 (@jeffersongoncalves)
* 4d67edfe67eae8d615c42a432c79d2b36789630e: fix: on nft 0.5, delete the table on its own before creating it (@jeffersongoncalves)

## 2.22.0 - 2026-12-01

### Changelog

* efbb516b9da7ce793c2ff0e4338f001727d765a8: Merge pull request #48 from jeffersongoncalves/feat/old-nft-386 (@jeffersongoncalves)
* d2ea134ccd0982dbf4691f44d06e65ad403f8d75: Update CHANGELOG (@github-actions[bot])
* 08b6109a92e6a6b241f25c76fcd95c49a7cf06dd: feat: run on 32-bit servers and on nft 0.5 (Ubuntu 16.04) (@jeffersongoncalves)

## 2.21.0 - 2026-12-01

### Changelog

* 9a61346d725dce7cf462e439eacd65aad9801068: Merge pull request #47 from jeffersongoncalves/feat/site-aliases (@jeffersongoncalves)
* 911baecf29ae39da3548be4fa2eaf5cddba374e3: Update CHANGELOG (@github-actions[bot])
* 5b9bd3b282438e7dee3ec8b4b55c3c25385682bc: feat(snapshot): always send aliases, null when a site has none (@jeffersongoncalves)
* d37d720570fd7992ec6140053e82680d6c1f961e: feat(snapshot): send every name of a site, and the proxies and redirects of their own domain (@jeffersongoncalves)

## 2.20.3 - 2026-11-30

### Changelog

* f45305c3140e8a53d678281361c13e95859bde1e: Merge pull request #46 from jeffersongoncalves/fix/diagnose-old-ping-socket-error (@jeffersongoncalves)
* ffaa5f56c8cb3f8bb40cb7a19c0760cd4a125f59: Update CHANGELOG (@github-actions[bot])
* 2ea4e002a6dd81deca18726d25b34b1a12b9f068: fix(diagnose): recognize old iputils' ping: icmp open socket: error (@jeffersongoncalves)

## 2.20.2 - 2026-11-30

### Changelog

* 2880772fdaaacf5771184406c7d1c2a2f7b6f02f: Update CHANGELOG (@github-actions[bot])
* 36ad47d49d1283ebbef48ccc46b5c1b00518e68a: fix(diagnose): only socket-open errors mean ping/mtr measured nothing (#45) (@jeffersongoncalves)

## 2.20.1 - 2026-11-30

### Changelog

* 645b46eb0418dcca00e7adbde275cac75fae1959: Update CHANGELOG (@github-actions[bot])
* 8a7c7130eb00ffa619d895ccee61ace195135350: fix: diagnose's ping and mtr without a raw socket (#44) (@jeffersongoncalves)

## 2.20.0 - 2026-11-28

### Changelog

* 012cbf0009316b6e3bac8f2fd3b6cc80964e5ea2: Update CHANGELOG (@github-actions[bot])
* 6966c39038c8c1dafba92ff7a5c30aa66f928dc6: feat: send the lines per rule and IP with the heartbeat, for the fleet's sum (#43) (@jeffersongoncalves)

## 2.19.0 - 2026-11-28

### Changelog

* b75caaa7bb2fdbf8293ccd50f0fc0f20bd1f0d48: Update CHANGELOG (@github-actions[bot])
* f7c28b7b5b3b03fe5232a7d6841c1469d93db49e: feat: a bad-requests rule for what isn't HTTP, on with monitor (#42) (@jeffersongoncalves)

## 2.18.0 - 2026-11-28

### Changelog

* 831d628eb05cae534445a3d5e97543db7bb962bf: Update CHANGELOG (@github-actions[bot])
* ca336d1f19a13754fd26dca4ba09ea8766c52b97: fix: a service ufw only opens to chosen IPs is not a public bind (#41) (@jeffersongoncalves)

## 2.17.0 - 2026-11-28

### Changelog

* 058c6dc3b663e12638ec030862ee8ff86bbcd636: Update CHANGELOG (@github-actions[bot])
* a2f794b10098539cd4e1a1998281aa935bb505d2: feat: count a forwarded client IP only when it came through a trusted proxy (#39) (@jeffersongoncalves)

## 2.16.1 - 2026-11-28

### Changelog

* 74bc0a08425db0267bf3b79da1d2d5fff980520d: Update CHANGELOG (@github-actions[bot])
* 44dc72abe7e2b29695184d229ed91fd634458b9d: fix: self-update on systemd older than 246 (#40) (@jeffersongoncalves)

## 2.16.0 - 2026-11-28

### Changelog

* 743432b64ce3241eaf669202b4850804740e3fce: Update CHANGELOG (@github-actions[bot])
* 1e52d4e7d3255ed5dd621483074013785b231fa0: feat: follow Docker containers by name or label as a rule source (#37) (@jeffersongoncalves)

## 2.15.0 - 2026-11-28

### Changelog

* fbea2806eac977fb86b2ce28280a69b76e25bf0b: Update CHANGELOG (@github-actions[bot])
* fb1e96ac3653751d06d70a8ba64402ec504c4aba: fix: check the certificate nginx serves, not only the ssl_certificate file (#35) (@jeffersongoncalves)

## 2.14.0 - 2026-11-28

### Changelog

* c053cb673b839cac12a70f3dd3c6fd6b5a871c2d: Update CHANGELOG (@github-actions[bot])
* 14fe44e4224f1e8303c4ff26a697efc9e914b4f4: feat: update to the release the central app asks for (#34) (@jeffersongoncalves)

## 2.13.0 - 2026-11-28

### Changelog

* 75118ae543dacc19931bc7b0b26977d343bac2a2: Update CHANGELOG (@github-actions[bot])
* 2ef8cae045828ce810c59b7dc681b0771cc7cfb9: fix: don't write /etc from the service, so the optional nginx rules apply again (#33) (@jeffersongoncalves)

## 2.12.0 - 2026-11-28

### Changelog

* e13fabfcc7be54d6fa9f221877762761813922c3: Update CHANGELOG (@github-actions[bot])
* 631eb1dd3cd808efbaf6467b7974a5a1c191cc7f: feat: send the request path of web bans to the central app (#32) (@jeffersongoncalves)

## 2.11.0 - 2026-11-28

### Changelog

* b75094a0ca75df313e4342f5515f70fb9065fc69: Update CHANGELOG (@github-actions[bot])
* a9c14e2b696dc95590ad818a63208225f0bc4171: feat: log probes on redirect-only server blocks so web_attack bans them (#31) (@jeffersongoncalves)

## 2.10.0 - 2026-11-28

### Changelog

* 003dbea7c2158c9866e766720e553d34d30269d4: Update CHANGELOG (@github-actions[bot])
* 6414f8248ea801e7d7c5f91e958c091f1276a795: feat: share the escalation ladder across servers (#30) (@jeffersongoncalves)

## 2.9.0 - 2026-11-27

### Changelog

* 993772d2ef9749a47e131f1c6ca6f36faade06d5: Update CHANGELOG (@github-actions[bot])
* ae33d47c62ec9204e323b34b10b75b9a79bab47d: feat: send the OS and interface addresses in the heartbeat (#29) (@jeffersongoncalves)
* dcfaeba0e16af0693566f390a70b1957d0b38f0f: fix: apply the optional nginx rules only with a web_attack rule (#28) (@jeffersongoncalves)

## 2.8.2 - 2026-11-27

### Changelog

* d00c8474b9257434e504dca86f76d0ee8f25e7a6: Update CHANGELOG (@github-actions[bot])
* 47d33793ae202374533af637bd5bd0ae2802e4ff: fix: skip the optional nginx rules on servers without nginx (#27) (@jeffersongoncalves)

## 2.8.1 - 2026-11-27

### Changelog

* d30c909441d0ac0655f21fe251a7111f4575e219: Update CHANGELOG (@github-actions[bot])
* 5fb754f2640bcc75634cb2eb6ff65ad98bdd29d6: fix: run nginx -t outside the service sandbox (#26) (@jeffersongoncalves)

## 2.8.0 - 2026-11-27

### Changelog

* 33b15f368c1f8c5230592a5979d3149e95ef57dc: Update CHANGELOG (@github-actions[bot])
* cb00b8e3c0c000ad07cba35ac8e36acf292c7f81: feat: optional nginx rules and diagnoses from the central app (#25) (@jeffersongoncalves)

## 2.7.0 - 2026-11-27

### Changelog

* 8b9438fef13618d90215939f0fdc8c56fbf081e2: Update CHANGELOG (@github-actions[bot])
* 01c94dba3850d7d486c842afe14ce3d0b57660ec: feat: add the diagnose command for clients that cannot connect (#24) (@jeffersongoncalves)
* 08e1b83f0cae1e18e7a2ef8ca6c5614b176cdff1: feat: add the monitor command and rules.d drop-in rules (#23) (@jeffersongoncalves)

## 2.6.0 - 2026-11-26

### Changelog

* d6643a6fc59aa9db7de65752f1256322de1e43c5: Update CHANGELOG (@github-actions[bot])
* 54c395785fe7a8485ea2b97ba1740a893a9b0364: feat: add report rules (events to the central app) and per-rule match counts in the heartbeat (#22) (@jeffersongoncalves)

## 2.5.0 - 2026-11-26

### Changelog

* 686c76f69c5c3af8999ed272a945fa9f0a377548: Update CHANGELOG (@github-actions[bot])
* 64968266f0ff56d8fdeca6efe54ba961e9277f3f: feat: take rule thresholds, windows and ban steps from the central app (#21) (@jeffersongoncalves)

## 2.4.0 - 2026-11-26

### Changelog

* 4d077c728fcea9f09452284bcb6e833ffb0f2278: Update CHANGELOG (@github-actions[bot])
* 41fe35daf0c70f2c77b18b377a395af1952d2b6a: feat: add nginx-enable/disable/sites/report, replay and status commands (#20) (@jeffersongoncalves)

## 2.3.0 - 2026-11-26

### Changelog

* a6ef79873859408eaeca982cd092008e7d8707f7: Update CHANGELOG (@github-actions[bot])
* 5c19777dcf99e2dadd49db644379d9d7ad97a3fe: feat: count pulled bans in the heartbeat's active_bans (#19) (@jeffersongoncalves)
* a9ef5841ec260afe04f092fba695bf4566cf40d9: feat: send the log lines that tripped a ban to the central app (#16) (@jeffersongoncalves)

## 2.2.2 - 2026-11-25

### Changelog

* 10758c290b0154f30a1b4b5f8c318dfcd6eb271e: Update CHANGELOG (@github-actions[bot])
* 4d91e1e85fdab0ceb6fb207e9764e13f8e3cc2ef: fix: end every nft script with a newline for nftables 0.8 (#18) (@jeffersongoncalves)

## 2.2.1 - 2026-11-25

### Changelog

* 6ed1526cc73f9827a2fe8ca09680573a05897577: Update CHANGELOG (@github-actions[bot])
* 3e776f38ab6f58d3457e40dde9ca844ebacd156f: fix: pass nft scripts through /dev/stdin for nftables before 0.9 (#17) (@jeffersongoncalves)

## 2.2.0 - 2026-11-25

### New

- `scanner-guard-agent ip IP...` tells what the agent does with an address: the nftables element that blocks it, the local ban and its expiry (or that the block comes from the central app), the offenses per rule, and the `ignore` entry that covers it. Read-only, works with the agent stopped (#15).
  
  ```
  203.0.113.7
    blocked:   yes, ban4 { 203.0.113.7 timeout 1d expires 23h12m }
    local ban: until 2026-11-26 20:14 -0300 (23h12m0s left)
    offense:   web_attack #1, last 2026-11-25 20:14 -0300
    ignored:   no
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  ```

### Fixed

- `nginx-test` counted sites as clients in logs that start with the site (`$server_name $remote_addr - ...`) (#14).

### Upgrade

```bash
curl -fsSL https://raw.githubusercontent.com/jeffersongoncalves/scanner-guard-agent/main/install.sh | sudo VERSION=2.2.0 sh
sudo systemctl restart scanner-guard-agent

































```
No config change.

**Full Changelog**: https://github.com/jeffersongoncalves/scanner-guard-agent/compare/2.1.0...2.2.0

## 2.1.0 - 2026-11-25

### Changelog

* 2bf29bfd331f00b8cffc75f25644f690e6f16085: Update CHANGELOG (@jeffersongoncalves)
* 0d34ec285dc111e20471423dde9042552dc75024: Update CHANGELOG (@jeffersongoncalves)
* c7e50d620adf12b9da8e26f2344189c659df87df: Update CHANGELOG (@jeffersongoncalves)
* 54560525547eaf275539b9681fd8f7754bcf0094: Update CHANGELOG (@jeffersongoncalves)
* a15d2ad2f1cc8eb9da39a4dd1a3c64f1b8f89cc4: feat: honor an ignore list pulled from the central app (#12) (@jeffersongoncalves)
* 5f6dcd134f2ef2ffe14877698b4bbe6011442d51: feat: set up nginx to block common attacks (#11) (@jeffersongoncalves)
* 25804a9b114f68e251b49048f7adb64d2d874049: feat: verify the signature of the denylist response (#13) (@jeffersongoncalves)

## 2.0.0 - 2026-11-24

### Breaking change

- `central.url` must be `https` (plain `http` only for `localhost`, `127.0.0.0/8` and `::1`), redirects included. With a remote `http` URL the agent refuses to start, so switch it to `https` **before** updating (#9).

### New

- nginx and Apache denylists, for servers behind a proxy or CDN, where nftables only sees the proxy. Optional, nothing changes without `denylists` in the config (#7).
  - The new `scanner-guard-reload@<service>.path` unit reloads the web server when the list changes and retries a failed reload.
  - Restore the client IP and put the proxy ranges in `ignore` first, see the [README](https://github.com/jeffersongoncalves/scanner-guard-agent/blob/2.0.0/README.md#behind-a-proxy-or-cdn-nginx-and-apache-denylists).
  

### Fixed

- Two central bans for the same IP in different spellings: the latest expiry now wins (#7).

### Upgrade

```bash
sudo grep url /etc/scanner-guard/agent.yaml   # must be https or empty
curl -fsSL https://raw.githubusercontent.com/jeffersongoncalves/scanner-guard-agent/main/install.sh | sudo VERSION=2.0.0 sh
sudo systemctl restart scanner-guard-agent



































```
**Full Changelog**: https://github.com/jeffersongoncalves/scanner-guard-agent/compare/1.1.0...2.0.0

## 1.1.0 - 2026-11-22

### Changelog

* 15027a43a02e1d0461b394a7942e4dcd2971f401: Create auto-assign.yml (@jeffersongoncalves)
* 3aadcceebfbc995f66d6dd246cdb139a58dbf045: Merge pull request #4 from jeffersongoncalves/feat/test-ban (@jeffersongoncalves)
* 9f07b0234224698b66b5d8cf9af1b19356284a67: feat: add test -ban to ban and report IPs from past logs (@jeffersongoncalves)
* 126a15e564b29e003c7526e3c64258995e78dd51: fix: create missing nftables table and retry failed bans on replay (@jeffersongoncalves)

## 1.0.1 - 2026-11-22

### Changelog

* 2e3166aee6a36d6f87173e721a9321b266627275: Merge pull request #3 from jeffersongoncalves/fix/docker-prerouting (@jeffersongoncalves)
* 2a66d7e8a37028c3dad03a7748c782cd40dc2102: fix: drop banned IPs in prerouting to cover Docker ports (@jeffersongoncalves)

## 1.0.0 - 2026-11-22

### Changelog

* 9be360b86faf42cf65dc499a50a25e7c92ab2af0: Merge pull request #1 from jeffersongoncalves/dependabot/github_actions/all-actions-a66a4e5de6 (@jeffersongoncalves)
* c39099d0a2e9b916f12d5c5fb3d1552d3e491c79: Merge pull request #2 from jeffersongoncalves/feat/persistent-state-and-heartbeat (@jeffersongoncalves)
* 4b3d8c49f58d949cf47a8c4eb3665dacc54956af: build(deps): Bump the all-actions group with 3 updates (@dependabot)
* 21ebe85a1b5480ef5a4543f1b11541b212f02139: feat: initial scanner-guard-agent (@jeffersongoncalves)
* 70a1a79b5def3ac392100faba17725d5b4f3668f: feat: persist escalation and local bans, send heartbeat (@jeffersongoncalves)
* de8f291890d846bf3a0848e6cf6df2ef30bb144f: fix: skip ignored and unrestorable bans on start (@jeffersongoncalves)
