[README.md](https://github.com/user-attachments/files/36287276/README.md)
# MW Lobby Admin Roni — C++ / Windows

Captura UDP, detecção automática da interface de rede ativa, nicks via **partystate** e fallback de payload, Force Host externo com **pattern scan + resolução RIP + validação de ponteiro/região** de globais (`dvar*`), painel de diagnóstico ao vivo e testes unitários com CTest.

## Estrutura do Repositório

```text
├── .github/
│   └── workflows/
│       └── windows.yml
├── src/
│   ├── protocol.hpp
│   ├── protocol.cpp
│   ├── memory.hpp
│   ├── memory.cpp
│   └── main.cpp
├── tests/
│   └── test_protocol.cpp
├── .gitignore
├── CMakeLists.txt
└── README.md
```

## Melhorias Implementadas

1. **Seleção automática de interface**: Pontua interfaces com IPv4 válido (não-loopback e não-APIPA) e prioriza Ethernet/Wi-Fi em vez de adaptadores virtuais ou *WAN Miniport (Network Monitor)*.
2. **Validação de ponteiro e região no Force Host x64**: Verifica endereços canônicos de 64 bits e permissões/comprometimento da região via `VirtualQueryEx` antes de escrever em `+0x5` (flags) e slots de valor (`+0x10`, `+0x18`, `+0x20`, `+0x28`, `+0x30`), confirmando a escrita no endereço alvo.
3. **Detecção de nicks mais resiliente**: Combina parser estruturado de `partystate` (`?4`, `?8`, `?9`) com varredura de gamertags em payloads UDP tanto para MW2 quanto para MW3, além de registrar eventos no painel de diagnóstico.
4. **Concorrência e build**: Sincronização por `std::mutex` em `pcap_t*`, checagem de privilégio de Administrador para regras do Firewall e compilação condicional de testes no CMake.

## Build e Testes

```bash
cmake -B build -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Execute o aplicativo final como **Administrador** para manipular regras do Firewall e acessar a memória do processo do jogo com as permissões adequadas.
