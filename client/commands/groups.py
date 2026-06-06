"""
Comandos de grupos: /gcriar, /gadicionar, /gremover, /grotacionar, /gsair, /grupos, /ginfo, /gchat.

Responsabilidade:
- Gerir o ciclo de vida de grupos (criar, adicionar/remover membros, rekey).
- Modo de chat interactivo de grupo (/gchat).
- Não trata push de grupo — esse papel é de push.py.
"""

from __future__ import annotations

import time
from typing import Any

from client import ui
from client.grupos_cliente import (
    MensagemGrupo,
    carregar_chave_grupo,
    carregar_hist_grupo,
    guardar_chave_grupo,
    guardar_msg_grupo,
    tem_chave_grupo,
)
from client.stub import StubServidor
from common.grupo import (
    cifrar_chave_para_membro,
    criar_mensagem_grupo,
    gerar_chave_grupo,
)
from common.limites import validar_msg_grupo, validar_texto_comando
from common.erros import ERRO_IDENTIDADE_INVALIDA, ERRO_PROCESSAMENTO_MENSAGEM, ERRO_OPERACAO_NAO_PERMITIDA

from .shared import (
    _obter_chaves_utilizador,
    _password_do_estado,
    _verificar_autenticado,
)
from .state import EstadoCliente


def cmd_gcriar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if not args:
        ui.erro_ui("Uso: /gcriar <nome>")
        return True
    _verificar_autenticado(estado)

    nome = " ".join(args)
    r = stub.criar_grupo(nome)
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao criar grupo")
        return True

    group_id = r["group_id"]
    chave = gerar_chave_grupo()
    pw = _password_do_estado(estado)
    guardar_chave_grupo(estado.user_id, group_id, chave, pw, epoch=1)

    ui.ok(f"Grupo '{nome}' criado! ID: {ui.negrito(group_id)}")
    ui.info("Adiciona membros com /gadicionar")
    return True


def cmd_gadicionar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) < 2:
        ui.erro_ui("Uso: /gadicionar <group_id> <utilizador>")
        return True
    _verificar_autenticado(estado)

    group_id = args[0]
    membro   = args[1]

    info = stub.info_grupo(group_id)
    if info.get("tipo") != "ok":
        ui.erro_publico(info.get("msg"), "Grupo nao encontrado ou nao es membro")
        return True
    epoch = int(info.get("key_epoch", 1))

    pw = _password_do_estado(estado)
    chave_local = carregar_chave_grupo(estado.user_id, group_id, pw)
    if chave_local is None:
        ui.erro_ui("Nao tens a chave deste grupo localmente; membro nao foi adicionado.")
        ui.info("Pede ao admin actual para redistribuir a chave antes de adicionar membros.")
        return True
    chave, chave_epoch = chave_local
    if chave_epoch != epoch:
        ui.erro_ui("A chave local deste grupo esta numa epoch diferente da epoch do servidor.")
        ui.info("Espera pela nova chave ou pede ao admin para rodar/redistribuir a chave.")
        return True

    try:
        _, dh_pub_membro = _obter_chaves_utilizador(estado, stub, membro)
    except ValueError as exc:
        ui.erro_ui(ERRO_IDENTIDADE_INVALIDA)
        return True

    try:
        envelope_chave = cifrar_chave_para_membro(
            grupo_id=group_id,
            chave_grupo=chave,
            sender_id=estado.user_id,
            sender_sign_priv=estado.priv["sign_priv"],
            membro_id=membro,
            membro_dh_pub=dh_pub_membro,
            epoch=epoch,
        )
    except Exception as exc:
        ui.erro_ui(ERRO_PROCESSAMENTO_MENSAGEM)
        return True

    r = stub.adicionar_membro_grupo(group_id, membro, key_envelope=envelope_chave)
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao adicionar membro")
        return True

    estado_chave = "entregue online" if r.get("key_online") else "guardada na mailbox"
    ui.ok(f"'{membro}' adicionado e chave de grupo {estado_chave} via E2EE.")
    return True


def cmd_gsair(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if not args:
        ui.erro_ui("Uso: /gsair <group_id>")
        return True
    _verificar_autenticado(estado)

    group_id = args[0]
    r = stub.pedir_saida_grupo(group_id)
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao pedir saida do grupo")
        return True

    if r.get("admin_transferido"):
        ui.ok("Pedido de saida registado e admin transferido automaticamente.")
        ui.info(
            f"O novo admin e {r.get('novo_admin')}; essa pessoa deve usar "
            f"/gremover {group_id} {estado.user_id} para finalizar com rekey."
        )
    else:
        ui.ok("Pedido de saida enviado ao admin.")
        ui.info("A saida fica concluida quando o admin usar /gremover com rekey.")
    return True


def cmd_gremover(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if len(args) < 2:
        ui.erro_ui("Uso: /gremover <group_id> <utilizador>")
        return True
    _verificar_autenticado(estado)

    group_id, membro = args[0], args[1]

    info = stub.info_grupo(group_id)
    if info.get("tipo") != "ok":
        ui.erro_publico(info.get("msg"), "Grupo nao encontrado ou nao es membro")
        return True

    if info.get("admin") != estado.user_id:
        ui.erro_ui(ERRO_OPERACAO_NAO_PERMITIDA)
        return True

    membros = [m for m in info.get("membros", []) if isinstance(m, str)]
    if membro not in membros:
        ui.erro_ui(f"'{membro}' nao pertence a este grupo.")
        return True
    if membro == estado.user_id:
        ui.erro_ui("O admin nao pode remover-se sem transferencia de admin.")
        return True

    restantes = [m for m in membros if m != membro]
    destinatarios_rekey = [m for m in restantes if m != estado.user_id]
    nova_epoch = int(info.get("key_epoch", 1)) + 1

    nova_chave = gerar_chave_grupo()
    pw = _password_do_estado(estado)
    rekey_envelopes = _preparar_rekey_envelopes(
        estado,
        stub,
        group_id=group_id,
        nova_chave=nova_chave,
        nova_epoch=nova_epoch,
        destinatarios=destinatarios_rekey,
    )
    if rekey_envelopes is None:
        return True

    r = stub.remover_membro_grupo(
        group_id,
        membro,
        key_epoch=nova_epoch,
        rekey_envelopes=rekey_envelopes,
    )
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao remover membro")
        return True

    guardar_chave_grupo(estado.user_id, group_id, nova_chave, pw, epoch=nova_epoch)
    ui.ok(f"'{membro}' removido do grupo.")
    ui.ok(
        "Rekey concluido: nova chave entregue/guardada para "
        f"{r.get('rekey_online', 0)}/{len(destinatarios_rekey)} membros online; "
        "os restantes ficam na mailbox."
    )
    return True


def cmd_grotacionar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if not args:
        ui.erro_ui("Uso: /grotacionar <group_id>")
        return True
    _verificar_autenticado(estado)

    group_id = args[0]
    info = stub.info_grupo(group_id)
    if info.get("tipo") != "ok":
        ui.erro_publico(info.get("msg"), "Grupo nao encontrado ou nao es membro")
        return True
    if info.get("admin") != estado.user_id:
        ui.erro_ui(ERRO_OPERACAO_NAO_PERMITIDA)
        return True

    membros = [m for m in info.get("membros", []) if isinstance(m, str)]
    destinatarios_rekey = [m for m in membros if m != estado.user_id]
    nova_epoch = int(info.get("key_epoch", 1)) + 1
    nova_chave = gerar_chave_grupo()
    pw = _password_do_estado(estado)
    rekey_envelopes = _preparar_rekey_envelopes(
        estado,
        stub,
        group_id=group_id,
        nova_chave=nova_chave,
        nova_epoch=nova_epoch,
        destinatarios=destinatarios_rekey,
    )
    if rekey_envelopes is None:
        return True

    r = stub.rotacionar_chave_grupo(
        group_id,
        key_epoch=nova_epoch,
        rekey_envelopes=rekey_envelopes,
    )
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao rodar chave do grupo")
        return True

    guardar_chave_grupo(estado.user_id, group_id, nova_chave, pw, epoch=nova_epoch)
    ui.ok(f"Chave do grupo rodada para epoch {r.get('key_epoch', nova_epoch)}.")
    ui.ok(
        "Nova chave entregue/guardada para "
        f"{r.get('rekey_online', 0)}/{len(destinatarios_rekey)} membros online; "
        "os restantes ficam na mailbox."
    )
    return True


def cmd_grupos(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    _verificar_autenticado(estado)

    r = stub.listar_grupos()
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao listar grupos")
        return True

    grupos = r.get("grupos", [])
    ui.cabecalho_secao("Os teus grupos")
    if not grupos:
        ui.info("Nao pertences a nenhum grupo. Usa /gcriar <nome> para criar um.")
        print()
        return True

    for i, g in enumerate(grupos, 1):
        gid  = g.get("group_id", "?")
        nome = g.get("nome", "?")
        adm  = g.get("admin", "?")
        mems = g.get("membros", [])
        tem  = tem_chave_grupo(estado.user_id, gid)
        cadeado = ui.verde("🔑") if tem else ui.amarelo("⚠ sem chave")
        print(f"  {ui.cinzento(str(i)+'.'):>5} {ui.negrito(nome)} {cadeado}")
        print(f"         ID: {ui.cinzento(gid)}  Admin: {adm}  Membros: {len(mems)}")
    print()
    ui.info("/gchat <group_id>  para enviar mensagem de grupo")
    print()
    return True


def cmd_ginfo(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if not args:
        ui.erro_ui("Uso: /ginfo <group_id>")
        return True
    _verificar_autenticado(estado)

    group_id = args[0]
    r = stub.info_grupo(group_id)
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Erro ao obter info do grupo")
        return True

    ui.cabecalho_secao(f"Grupo: {r.get('nome', '?')}")
    ui.info(f"ID     : {r['group_id']}")
    ui.info(f"Admin  : {r['admin']}")
    ui.info(f"Membros: {', '.join(r.get('membros', []))}")
    ui.info(f"Epoch  : {r.get('key_epoch', 1)}")
    tem = tem_chave_grupo(estado.user_id, group_id)
    ui.info(f"Chave  : {' disponivel' if tem else '✗ nao tens a chave (pede ao admin)'}")
    print()
    return True


def cmd_gchat(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    if not args:
        ui.erro_ui("Uso: /gchat <group_id>")
        return True
    _verificar_autenticado(estado)

    group_id = args[0]
    r = stub.info_grupo(group_id)
    if r.get("tipo") != "ok":
        ui.erro_publico(r.get("msg"), "Grupo nao encontrado ou nao es membro")
        return True

    pw = _password_do_estado(estado)
    chave_local = carregar_chave_grupo(estado.user_id, group_id, pw)
    if chave_local is None:
        ui.erro_ui("Nao tens a chave deste grupo. Pede ao admin para te re-adicionar.")
        return True
    chave, chave_epoch = chave_local
    server_epoch = int(r.get("key_epoch", 1))
    if chave_epoch != server_epoch:
        ui.erro_ui(
            f"A tua chave local esta na epoch {chave_epoch}, "
            f"mas o servidor esta na epoch {server_epoch}."
        )
        ui.info("Espera pela nova chave via inbox/push ou pede ao admin para rodar a chave.")
        return True

    _modo_chat_grupo(
        estado,
        stub,
        group_id,
        r.get("nome", group_id),
        chave,
        server_epoch,
        pw,
    )
    return True


# ── Modo chat de grupo ────────────────────────────────────────────────────────


def _modo_chat_grupo(
    estado: EstadoCliente,
    stub: StubServidor,
    group_id: str,
    nome_grupo: str,
    chave: bytes,
    epoch: int,
    password: str,
) -> None:
    import shutil
    w = shutil.get_terminal_size((80, 24)).columns
    ui.limpar_ecra()
    print(ui._cor("▓" * w, ui.CIANO))
    print(f"  {ui.negrito(nome_grupo)}  {ui.cinzento('grupo · ' + group_id)}")
    print(ui._cor("▓" * w, ui.CIANO))
    print(ui.cinzento("  /voltar para sair · mensagem e Enter para enviar"))
    print(ui.cinzento("─" * w))

    hist = carregar_hist_grupo(estado.user_id, group_id, password=password)
    if hist:
        for msg in hist[-20:]:
            _imprimir_msg_grupo(msg, estado.user_id, w)
    else:
        print(ui.cinzento("  (sem mensagens ainda)"))
    print()

    while True:
        try:
            linha = input(f"  {ui.negrito('Eu')} → ").strip()
        except (EOFError, KeyboardInterrupt):
            return

        if not linha:
            continue
        if linha in ("/voltar", "/back"):
            return
        if linha.startswith("/"):
            ui.aviso("Usa /voltar para sair do chat de grupo.")
            continue

        try:
            info_atual = stub.info_grupo(group_id)
            if info_atual.get("tipo") != "ok":
                ui.erro_publico(info_atual.get("msg"), "Grupo indisponivel")
                return
            epoch_atual = int(info_atual.get("key_epoch", 1))
            if epoch_atual != epoch:
                sincronizado = _sincronizar_chave_epoch_grupo(
                    estado,
                    group_id=group_id,
                    password=password,
                    epoch_chat=epoch,
                    epoch_servidor=epoch_atual,
                )
                if sincronizado is None:
                    continue
                chave, epoch = sincronizado
            validar_texto_comando("/gchat", linha)
            msg_cifrada = criar_mensagem_grupo(
                grupo_id=group_id,
                sender_id=estado.user_id,
                chave_grupo=chave,
                sender_sign_priv=estado.priv["sign_priv"],
                texto=linha,
                epoch=epoch,
            )
            validar_msg_grupo(msg_cifrada)
            r = stub.enviar_grupo(group_id, msg_cifrada)
            if r.get("tipo") != "ok":
                info_apos_erro = stub.info_grupo(group_id)
                if info_apos_erro.get("tipo") == "ok":
                    epoch_apos_erro = int(info_apos_erro.get("key_epoch", 1))
                    if epoch_apos_erro != epoch:
                        sincronizado = _sincronizar_chave_epoch_grupo(
                            estado,
                            group_id=group_id,
                            password=password,
                            epoch_chat=epoch,
                            epoch_servidor=epoch_apos_erro,
                        )
                        if sincronizado is not None:
                            chave, epoch = sincronizado
                        continue
                ui.erro_publico(r.get("msg"), "Erro ao enviar")
                continue

            msg = MensagemGrupo(
                group_id=group_id,
                remetente=estado.user_id,
                texto=linha,
                timestamp=time.time(),
            )
            guardar_msg_grupo(estado.user_id, msg, password=password)
            _imprimir_msg_grupo(msg, estado.user_id, w)

            entregues = r.get("entregues_online", 0)
            total     = r.get("membros_total", 0)
            if entregues < total:
                print(ui.cinzento(f"  ({entregues}/{total} online - restantes receberao offline)"))

        except Exception:
            ui.erro_ui(ERRO_PROCESSAMENTO_MENSAGEM)


def _sincronizar_chave_epoch_grupo(
    estado: EstadoCliente,
    *,
    group_id: str,
    password: str,
    epoch_chat: int,
    epoch_servidor: int,
) -> tuple[bytes, int] | None:
    chave_local = carregar_chave_grupo(estado.user_id, group_id, password)
    if chave_local is None:
        ui.aviso(
            f"A epoch do grupo mudou de {epoch_chat} para {epoch_servidor}, "
            "mas ainda nao tens a nova chave local."
        )
        ui.info("Processa a inbox ou espera pelo push da nova chave antes de enviar.")
        return None

    chave, epoch_local = chave_local
    if epoch_local != epoch_servidor:
        ui.aviso(
            f"A epoch do grupo mudou para {epoch_servidor}, "
            f"mas a chave local ainda esta na epoch {epoch_local}."
        )
        ui.info("Processa a inbox ou pede ao admin para redistribuir/rodar a chave.")
        return None

    ui.info(f"Epoch do grupo atualizada para {epoch_servidor}; a nova chave local foi carregada.")
    return chave, epoch_local


def _imprimir_msg_grupo(msg: MensagemGrupo, meu_id: str, w: int) -> None:
    import datetime
    hora = datetime.datetime.fromtimestamp(msg.timestamp).strftime("%H:%M")
    if msg.remetente == meu_id:
        linha = f" {msg.texto} "
        pad = w - len(linha) - 2
        print(" " * max(0, pad) + ui._cor(linha, ui.BOLD, ui.AZUL) + "  ")
        print(ui.cinzento(f"{'Eu':>8}  {hora}".rjust(w)))
    else:
        print("  " + ui._cor(f" {msg.texto} ", ui.MAGENTA))
        print(ui.cinzento(f"  {msg.remetente}  {hora}"))
    print()


def _preparar_rekey_envelopes(
    estado: EstadoCliente,
    stub: StubServidor,
    *,
    group_id: str,
    nova_chave: bytes,
    nova_epoch: int,
    destinatarios: list[str],
) -> dict[str, dict[str, Any]] | None:
    rekey_envelopes: dict[str, dict[str, Any]] = {}
    for m in destinatarios:
        try:
            _, dh_pub = _obter_chaves_utilizador(estado, stub, m)
            rekey_envelopes[m] = cifrar_chave_para_membro(
                grupo_id=group_id,
                chave_grupo=nova_chave,
                sender_id=estado.user_id,
                sender_sign_priv=estado.priv["sign_priv"],
                membro_id=m,
                membro_dh_pub=dh_pub,
                epoch=nova_epoch,
            )
        except ValueError:
            ui.erro_ui(ERRO_IDENTIDADE_INVALIDA)
            return None
        except Exception:
            ui.erro_ui(ERRO_PROCESSAMENTO_MENSAGEM)
            return None
    return rekey_envelopes
