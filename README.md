# Chat Seguro E2EE - SSI 26

Sistema de conversacao em Python com arquitetura cliente-servidor sobre TCP, mensagens ponta-a-ponta cifradas, PKI propria, suporte de grupos, mensagens *offline* e modo P2P/PGP-like.

Grupo G06 · Luís Coelho (A106843) · Ana Freitas (A106853) · Matilde Teixeira (A106876)

---

## Requisitos

- **Python:** 3.10+ (testado com Python 3.12.7)
- **SO:** Linux (testado em Ubuntu 24.10)
- **Dependencias:** `cryptography >= 41`

Instalacao:

```bash
python3 -m pip install -r requirements.txt
```

## Execução

Servidor:

```bash
python3 -m server.servidor
```

Admin (CLI no servidor):

- Com o servidor a correr, usa o prompt `[admin]` no terminal do servidor.
- Revogar utilizador: `/revogar <utilizador> [motivo]`
- Sair do prompt: `/sair`

Cliente:

```bash
python3 -m client
```

O cliente tenta ligar ao servidor em `127.0.0.1:9999`. Se o servidor nao estiver disponivel, continua em modo offline/P2P.

---

## Comandos principais

Conta e mensagens diretas:

- `/registar <utilizador>`
- `/login <utilizador>`
- `/rotacionar`
- `/msg <utilizador> <texto>`
- `/chat <utilizador>`
- `/inbox`
- `/contactos`, `/adicionar`, `/remover`, `/online`
- `/cert [utilizador|ca]`
- `/ca_reset`

Grupos:

- `/gcriar <nome>`
- `/gadicionar <group_id> <utilizador>`
- `/gremover <group_id> <utilizador>`
- `/grotacionar <group_id>`
- `/gsair <group_id>`
- `/grupos`, `/ginfo <group_id>`, `/gchat <group_id>`

P2P:

- `/p2parrancar [porto]`
- `/p2pparar`
- `/p2pligar <utilizador> <host> <porto>`
- `/p2pmsg <utilizador> <texto>`
- `/p2pexportar`
- `/p2pimportar <json|campos>`
- `/p2pestado`, `/p2ppendentes`, `/p2pcancelar`

## Testes

```bash
python3 -m unittest -v          # suite completa
python3 -m unittest test_all -v # via entrypoint dedicadopython3 -m unittest -v
```
