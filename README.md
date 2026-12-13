[README.md](https://github.com/user-attachments/files/36272433/README.md)
# MW Lobby Admin Roni — C++ / Windows

Captura UDP, nicks via **partystate**, Force Host externo com **pattern scan + resolução RIP** de globais (dvar*). Fork de trabalho com as correções de parser e de Force Host x64 — o projeto original em andamento não é alterado.

## Correções implementadas neste repositório

Baseadas na engenharia reversa documentada (MW2KT, referências públicas de dvar_t x64 e na matriz de RE da branch `feature/player-detection-ui-forcehost-safety` do repositório original):

1. **Parser partystate no formato confirmado (MW2KT)** — cabeçalho real: tipo de pacote no offset 20, `playerCount` no 21; registros em **+130** (lista completa `?4` / primeira parte `?8`) e **+22** (continuação `?9`); registro de 73/74 bytes + nome. Substitui a aproximação frágil `body += 90` da versão anterior.
2. **Endianness das portas corrigida** — portas interna/externa dos membros são **big-endian** no protocolo (28960 = bytes `71 20`). A versão anterior lia em ordem de host e registrava 8305 no lugar de 28960.
3. **Deduplicação por SteamID** — remontagem de fragmentos `?8`+`?9` sem jogadores repetidos.
4. **Force Host x64 corrigido** — destrava o byte de flags (`+0x5` = 0, dvar cheat-protected) e escreve o valor em `+0x10` (**current**, confirmado por consumidores reais do build x64), `+0x18` (latched, union de 8 bytes) e `+0x20/+0x28/+0x30` (union de 16 bytes do IW4X 4.2). A versão anterior só escrevia latched/reset e nunca o slot current — por isso não funcionava.

## Detecção de jogadores MW3 (corrigida)

O `iw5mp.exe` também migrou para **x64** na atualização de segurança da Steam (setembro de 2026 — verificado via PCGamingWiki/Detect It Easy), então o mesmo caminho de Force Host por dvar se aplica.

- **Portas MW3 corrigidas** (Steam): UDP **3074** (jogo/NAT), **27014–27036** (dedicado/query Steam) e **30000–30150** (faixa de peer observada nas capturas). A versão anterior só capturava 3074–3200 + 30000–30150 e perdia o tráfego de lobby/dedicado.
- **Filtro BPF do MW3** atualizado para as mesmas faixas.
- **Fallback de gamertags no payload** — o layout do registro de membro do IW5 não é público; quando o parser estruturado (formato MW2KT) não encontra nada no MW3, o app varre o payload por gamertags ASCII NUL-terminated (independe de offsets, funciona em qualquer variante de partystate). Com exatamente 1 nick novo no payload, ele é atribuído ao endpoint remoto do pacote.
- Contador de "Nicks payload MW3" na barra de status.

### Portas por jogo

| Jogo | Portas UDP |
|---|---|
| MW2 (`iw4mp.exe`) | 28960–29050, 27014–27016, 30000–30150 |
| MW3 (`iw5mp.exe`) | 3074–3200, 27014–27036, 30000–30150 |

## Force Host 64-bit (Steam vanilla)

Offsets absolutos antigos (ex. `133A5A4`) **não funcionam** nos executáveis x64 atuais (MW2 e MW3).

### AOBs recomendados (analisados nos bins)

**MW2 (`iw4mp.exe`) e MW3 (`iw5mp.exe`) — xblive_hostingprivateparty:**
```
45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D
```
(mesmo formato nas duas builds; o scan resolve o global em runtime)

### O que o scan faz

1. Localiza o AOB no módulo principal
2. Procura `mov [rip+disp], rax` (`48 89 05`) na vizinhança
3. Resolve o **VA do global** (ponteiro de dvar)
4. Preenche o offset manual e usa esse alvo no Force Host

Marque **ptr+12** só se estiver na lógica clássica de ponteiro de party; para global de dvar, teste também **desmarcado** (escrita direta).

> **Limite conhecido:** o DVAR `party_host` não existe no Steam x64 (foi compilado fora). A escrita de dvar corrigida aqui cobre os layouts conhecidos de `dvar_t`, mas o caminho definitivo é o perfil IW4x validado por hash (NAT aberto + neutralização de migração), documentado na branch `feature/player-detection-ui-forcehost-safety` do repositório original.

## Build

Qt 6 + Npcap SDK + CMake, x64. Execute como Administrador. O workflow do GitHub Actions compila automaticamente a cada push.
