[README.md](https://github.com/user-attachments/files/36286256/README.md)
# MW Lobby Admin Roni — C++ / Windows

Captura UDP, nicks via **partystate**, Force Host externo com **pattern scan + resolução RIP** de globais (`dvar*`), painel de diagnóstico ao vivo e suíte de testes unitários com CTest.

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

1. **Arquitetura modular**: Separação entre lógica de protocolo/portas/padrões (`src/protocol.*`), acesso a processos/memória/RIP (`src/memory.*`), interface gráfica + log (`src/main.cpp`) e testes unitários (`tests/test_protocol.cpp`).
2. **Parser `partystate` e portas**: Suporte a pacotes `?4`, `?8`, `?9` e fallback de leitura, deduplicação por `steamId`, conversão segura de portas big-endian via `qFromBigEndian<quint16>` e fallback de gamertags ASCII para MW3.
3. **Force Host x64 (`dvar_t`)**: Resolução de alvos via `mov [rip+disp]` (`48 89 05` / `15` / `1D`) e escrita em `+0x5` (flags) e slots de valor (`+0x10`, `+0x18`, `+0x20`, `+0x28`, `+0x30`), além da opção `ptr+12`.
4. **Concorrência e observabilidade**: Sincronização por `std::mutex` nas chamadas `pcap_t*`, checagem de privilégio de Administrador para regras de firewall (`netsh advfirewall`) e painel de log na interface.

## Build e Testes

```bash
cmake -B build -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Execute o aplicativo final como **Administrador** para manipular regras do Firewall e acessar a memória do processo do jogo com as permissões adequadas.
