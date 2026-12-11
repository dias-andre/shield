# TODO: pendências para a versão 0.2.0

Anotado em 2026-12-08. Revisado em 2026-12-11: README e o bug do `ssh-add -D` resolvidos; o resto segue pendente.

## 1. Preparação

- [ ] `CHANGELOG.md`: renomear `## [Unreleased]` para `## [0.2.0] - <data>` e deixar um `[Unreleased]` vazio acima.
- [x] Tag: decidido `v0.2.0` (necessário para `go install`). `install.sh`, `PKGBUILD` e `release.sh` ajustados; `0.1.0` segue sem `v`.
- [x] `README.md`: remover o marcador de conflito `>>>>>>> origin/claude/export-vault` (1b2de2a).
- [x] `README.md`: "Pre-built Binaries" extraía a `0.1.0` e só copiava o CLI; agora usa a `0.2.0` e instala `shield` e `shieldd`.

## 2. Assinatura

- [x] Registrar a chave pública em `signing/allowed_signers` (está vazio): `scripts/release.sh --register-key <chave.pub>`.
- [x] Adicionar a mesma chave no GitHub como Signing key.
- [ ] (testado com `--allow-dirty` em 2026-12-11: build, assinatura e verificação OK) Rodar `scripts/release.sh` numa `main` limpa e `scripts/verify-release.sh --fingerprint`.
- [ ] Testar `verify-release.sh --github` ao vivo (no sandbox deu 403).

## 3. Publicação

- [ ] Criar e enviar a tag.
- [ ] Subir os tarballs, `sha256sums.txt` e a assinatura num GitHub Release (sem isso o `install.sh` padrão falha).

## 4. Depois de publicado

- [ ] Testar `curl ... install.sh | sh`, com `--list-versions` e `--version 0.1.0` (só o CLI).
- [ ] Atualizar o checksum do `PKGBUILD` e testar `makepkg`.

## Decisões em aberto

- [ ] `install.sh` verificar a assinatura já na 0.2.0 ou na 0.3? Hoje só confere o checksum.

## Bugs conhecidos

- [x] `shield connect` rodava `ssh-add -D` e apagava todas as chaves do agente. Resolvido: `shield ssh` usa um agente por sessão no daemon (61ceff5, caca45b).

## Teste manual, com o Secret Service real

- [x] `setup`, `export vault` e `export entries` (2026-12-11, em modo PIN e em modo keyring com keyring isolado; não testado com o Secret Service real do usuário).
- [x] Abrir a cópia exportada com um daemon iniciado com `SHIELD_VAULT_PATH` (2026-12-11). A cópia `--raw` de um cofre em modo keyring não abre em outro keyring, como documentado.
- [ ] Migrar um cofre antigo: testado só o formato da 0.1.0 (chave mestra legada), com keyring isolado (2026-12-11). Faltam 0.3 (só PIN) e 0.4 (`key-a` compartilhado).
