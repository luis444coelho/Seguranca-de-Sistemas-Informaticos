"""
Comandos do modo descentralizado (P2P / PGP-like).

Novos comandos expostos ao utilizador:
    /p2pligar   <user> <host> <porto>   — regista endereço P2P de um peer
    /p2pmsg     <user> <texto>          — envia mensagem directa (sem servidor)
    /p2pinbox                           — busca mensagens P2P pendentes (offline)
    /p2pestado                          — mostra estado do nó P2P local
    /p2ppendentes                       — lista mensagens por entregar
    /p2pexportar                        — exporta cartão de identidade (chaves públicas)
    /p2pimportar <user> <sign_b64> <dh_b64> [host] [porto]
                                        — importa chaves de um peer fora-de-banda

Filosofia PGP-like:
    - As mensagens são cifradas com E2EE exactamente como no modo normal.
    - O servidor é opcional: se o peer estiver online, a entrega é directa.
    - Se o peer estiver offline, a mensagem fica na caixa de saída local.
    - As chaves públicas podem ser trocadas fora-de-banda (sem servidor).
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

from client import ui
from client.contactos import registar_mensagem_enviada
from client.stub import StubServidor
from common.config import DIR_CLIENTE
from common.crypto import assinar, b64_para_pub_ed25519, verificar_assinatura
from common.e2ee import criar_envelope
from common.limites import validar_envelope_direto, validar_texto_comando
from common.pki import Certificate
from common.erros import (
    ERRO_IDENTIDADE_INVALIDA,
    ERRO_MENSAGEM_INVALIDA,
    ERRO_PEDIDO_INVALIDO,
)

from client.p2p.p2p_enderecos import (
    listar_enderecos,
    registar_endereco,
)
from client.p2p.p2p_helpers import (
    chaves_pub_locais,
    enviar_directo,
    obter_chaves_peer,
    responder_hello_p2p,
    validar_hello_p2p,
)
from client.p2p.p2p_metricas import carregar_metricas
from client.p2p.p2p_keyring import (
    calcular_fingerprint_peer,
    carregar_chave_peer,
    formatar_fingerprint_peer,
    listar_chaves_peer,
)
from client.p2p.p2p_outbox import (
    carregar_pendentes,
    contar_pendentes,
    guardar_pendente,
    limpar_pendentes_expirados,
    remover_pendente,
)
from common.config import P2P_OUTBOX_TTL_SEGUNDOS

from client.commands.shared import _password_do_estado, _verificar_autenticado
from client.commands.shared import _ca_pub_b64, _limpar_id
from client.commands.state import EstadoCliente


# ── Comandos ─────────────────────────────────────────────────────────────────


def _resposta_confirmacao_positiva(resposta: str) -> bool:
    return resposta.strip().lower() in {"s", "sim", "y", "yes"}


def _confirmar_fingerprint_visual(
    peer_id: str,
    fingerprint: str,
    *,
    host: str | None = None,
    porto: int = 0,
    fingerprint_antigo: str | None = None,
) -> bool:
    ui.cabecalho_secao("Confirmação visual P2P")
    ui.info(
        "Compara esta fingerprint com o peer por um canal independente "
        "(voz, videochamada, presencial, etc.)."
    )
    print(f"    peer        : {ui.negrito(peer_id)}")
    if host and porto:
        print(f"    endereço    : {host}:{porto}")
    if fingerprint_antigo and fingerprint_antigo != fingerprint:
        print(f"    anterior    : {formatar_fingerprint_peer(fingerprint_antigo)}")
        print(f"    nova        : {formatar_fingerprint_peer(fingerprint)}")
        ui.aviso("A fingerprint do peer mudou. Só confirmes se validaste a troca por outro canal.")
    else:
        print(f"    fingerprint : {formatar_fingerprint_peer(fingerprint)}")
    resposta = input("  Confirmas esta fingerprint? [sim/N]: ").strip()
    return _resposta_confirmacao_positiva(resposta)


def _payload_cartao_p2p(bloco: dict[str, Any]) -> bytes:
    sem_sig = {k: v for k, v in bloco.items() if k != "sig_p2p"}
    return json.dumps(
        sem_sig,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _assinar_cartao_p2p(bloco: dict[str, Any], estado: EstadoCliente) -> str:
    assinatura = assinar(estado.priv["sign_priv"], _payload_cartao_p2p(bloco))
    return base64.b64encode(assinatura).decode("utf-8")


def _verificar_assinatura_cartao_p2p(bloco: dict[str, Any], sign_b64: str) -> bool:
    sig_b64 = bloco.get("sig_p2p")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    try:
        assinatura = base64.b64decode(sig_b64, validate=True)
        sign_pub = b64_para_pub_ed25519(sign_b64)
    except Exception as exc:
        raise ValueError("Assinatura do cartão P2P inválida.") from exc

    if not verificar_assinatura(sign_pub, _payload_cartao_p2p(bloco), assinatura):
        raise ValueError("Assinatura do cartão P2P inválida.")
    return True


def _caminho_certificado_local(user_id: str) -> Path:
    return Path(DIR_CLIENTE) / f"{_limpar_id(user_id)}.cert.json"


def _carregar_certificado_local_para_cartao(
    user_id: str,
    sign_b64: str,
    dh_b64: str,
) -> dict[str, Any]:
    cert_path = _caminho_certificado_local(user_id)
    if not cert_path.exists():
        raise ValueError("Certificado PKI local não encontrado para assinar o cartão P2P.")

    try:
        cert_dict = json.loads(cert_path.read_text(encoding="utf-8"))
        cert = Certificate.from_dict(cert_dict)
    except Exception as exc:
        raise ValueError("Certificado PKI local inválido para assinar o cartão P2P.") from exc

    if cert.subject != user_id or cert.sign_pub != sign_b64 or cert.dh_pub != dh_b64:
        raise ValueError("O certificado PKI local não corresponde às chaves atuais do utilizador.")

    ca_pub_b64 = _ca_pub_b64()
    if ca_pub_b64:
        try:
            cert.verificar(b64_para_pub_ed25519(ca_pub_b64))
        except ValueError as exc:
            raise ValueError("O certificado PKI local falhou validação pela CA.") from exc

    return cert_dict


def _validar_cartao_p2p_importado(
    bloco: dict[str, Any],
    peer_id: str,
    sign_b64: str,
    dh_b64: str,
) -> tuple[bool, bool, list[str]]:
    avisos: list[str] = []
    cartao_assinado = _verificar_assinatura_cartao_p2p(bloco, sign_b64)
    certificado_validado = False

    cert_dict = bloco.get("certificado")
    if isinstance(cert_dict, dict):
        try:
            cert = Certificate.from_dict(cert_dict)
        except Exception as exc:
            raise ValueError("Certificado PKI inválido no cartão P2P.") from exc

        if cert.subject != peer_id or cert.sign_pub != sign_b64 or cert.dh_pub != dh_b64:
            raise ValueError("Cartão P2P inconsistente com o certificado PKI do peer.")

        ca_pub_b64 = _ca_pub_b64()
        if ca_pub_b64:
            try:
                cert.verificar(b64_para_pub_ed25519(ca_pub_b64))
            except ValueError as exc:
                raise ValueError("Certificado PKI do peer inválido no cartão P2P.") from exc
            certificado_validado = True
        else:
            avisos.append(
                "Cartão inclui certificado PKI, mas a CA local não está disponível para validação agora."
            )
    elif cartao_assinado:
        avisos.append(
            "Cartão assinado sem certificado PKI; a ligação à identidade principal não pôde ser validada."
        )
    else:
        avisos.append(
            "Cartão sem assinatura PKI; a confiança fica limitada à confirmação visual da fingerprint."
        )

    return cartao_assinado, certificado_validado, avisos


def cmd_p2pligar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Regista o endereço P2P directo de um peer.

    Uso: /p2pligar <user> <host> <porto>
    """
    if len(args) < 3:
        ui.erro_ui("Uso: /p2pligar <user> <host> <porto>")
        return True
    _verificar_autenticado(estado)

    peer_id = args[0]
    host    = args[1]
    try:
        porto = int(args[2])
    except ValueError:
        ui.erro_ui("Porto tem de ser um número inteiro.")
        return True

    registar_endereco(estado.user_id, peer_id, host, porto, password=_password_do_estado(estado))
    ui.ok(f"Endereço P2P de '{peer_id}' registado: {host}:{porto}")
    ui.info("Usa /p2pmsg para enviar mensagens directas.")
    return True


def cmd_p2pmsg(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Envia uma mensagem E2EE directamente ao peer (sem servidor).

    Uso: /p2pmsg <user> <texto...>

    Comportamento:
    - Tenta entrega directa P2P.
    - Se o peer não estiver acessível E o servidor estiver ligado, tenta via servidor.
    - Se ambos falharem, guarda na caixa de saída P2P para retransmissão automática.
    """
    if len(args) < 2:
        ui.erro_ui("Uso: /p2pmsg <user> <texto>")
        return True
    _verificar_autenticado(estado)

    destinatario = args[0]
    texto = " ".join(args[1:])
    try:
        validar_texto_comando("/p2pmsg", texto)
    except ValueError as exc:
        ui.erro_publico(str(exc), ERRO_MENSAGEM_INVALIDA)
        return True

    par = obter_chaves_peer(estado, stub, destinatario)
    if par is None:
        ui.erro_ui(
            f"Não conheço as chaves de '{destinatario}'.\n"
            "  Usa /p2pimportar ou /p2pligar para registar o peer fora-de-banda,\n"
            "  ou garante ligação ao servidor para obter as chaves automaticamente."
        )
        return True

    sign_pub, dh_pub = par
    envelope = criar_envelope(
        sender_id=estado.user_id,
        receiver_id=destinatario,
        sender_sign_priv=estado.priv["sign_priv"],
        receiver_dh_pub=dh_pub,
        plaintext={"texto": texto},
    )
    try:
        validar_envelope_direto(envelope)
    except ValueError as exc:
        ui.erro_publico(str(exc), ERRO_MENSAGEM_INVALIDA)
        return True

    # 1. Tentativa de entrega directa P2P
    if enviar_directo(estado, destinatario, envelope, sign_pub):
        registar_mensagem_enviada(
            estado.user_id,
            destinatario,
            texto,
            password=_password_do_estado(estado),
        )
        ui.ok(f"Mensagem entregue directamente a '{destinatario}' (P2P).")
        return True

    # 2. Fallback: via servidor (se ligado)
    if stub.ligado:
        try:
            resposta = stub.enviar_envelope(destinatario, envelope)
            if resposta.get("tipo") == "ok":
                registar_mensagem_enviada(
                    estado.user_id,
                    destinatario,
                    texto,
                    password=_password_do_estado(estado),
                )
                if resposta.get("entregue", False):
                    ui.ok(f"Mensagem entregue via servidor a '{destinatario}'.")
                else:
                    ui.info(f"Mensagem guardada no servidor ('{destinatario}' offline).")
                return True
        except ConnectionError:
            pass

    # 3. Último recurso: caixa de saída P2P local
    password = _password_do_estado(estado)
    entry_id = guardar_pendente(estado.user_id, destinatario, envelope, password=password)
    registar_mensagem_enviada(
        estado.user_id,
        destinatario,
        texto,
        password=password,
    )
    ui.aviso(
        f"Peer '{destinatario}' inacessível e servidor indisponível.\n"
        f"  Mensagem guardada localmente (ID: {entry_id[:8]}…).\n"
        "  Será entregue automaticamente quando o peer voltar a estar online."
    )
    return True


def cmd_p2pinbox(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Busca mensagens offline do servidor E tenta entregar pendentes P2P.

    Uso: /p2pinbox
    """
    _verificar_autenticado(estado)

    # 1. Mensagens offline no servidor
    if stub.ligado:
        from client.commands.messages import cmd_inbox
        cmd_inbox(estado, stub, args)
    else:
        ui.aviso("Sem ligação ao servidor — a saltar inbox remota.")

    # 2. Mensagens P2P pendentes de saída — forçar tentativa imediata
    password = _password_do_estado(estado)
    pendentes = contar_pendentes(estado.user_id, password=password)
    if pendentes:
        retrans = getattr(estado, "_p2p_retrans", None)
        if retrans:
            for peer in pendentes.keys():
                retrans.forcar_tentativa(peer)

        ui.cabecalho_secao("Mensagens P2P pendentes")
        total = sum(pendentes.values())
        for peer, n in pendentes.items():
            ui.info(f"  {peer}: {n} mensagem(ns) por entregar")
        print()
        ui.info(f"Total: {total} mensagem(ns) aguardam entrega directa.")
        if retrans:
            ui.info("Tentativa imediata de retransmissão agendada.")
        else:
            ui.info("Retransmissor inactivo — usa /p2parrancar para activar entrega automática.")
        ui.info("Usa /p2pligar para registar o endereço P2P do peer se ainda não o fizeste.")
    else:
        ui.info("Sem mensagens P2P pendentes.")

    return True


def cmd_p2pestado(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Mostra o estado do nó P2P local.

    Uso: /p2pestado
    """
    _verificar_autenticado(estado)
    ui.cabecalho_secao("Estado P2P")

    # Nó de escuta
    no = getattr(estado, "_p2p_no", None)
    if no and no.activo:
        ui.ok(f"Nó P2P activo — a escutar na porta {no.porto}")
        ui.info(
            f"Partilha o teu endereço com peers:\n"
            f"    /p2pimportar {estado.user_id} <sign_pub> <dh_pub> <teu_ip> {no.porto}"
        )
    else:
        ui.aviso("Nó P2P inactivo. Inicia com /p2parrancar.")

    # Livro de endereços
    password = _password_do_estado(estado)
    enderecos = listar_enderecos(estado.user_id, password=password)
    peers_keyring = listar_chaves_peer(estado.user_id, password=password)
    print()
    if enderecos:
        ui.info(f"Peers registados ({len(enderecos)}):")
        for peer, info in enderecos.items():
            ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(info.get("ts", 0)))
            print(
                f"    {ui.negrito(peer):32}  {info['host']}:{info['porto']}"
                f"  (registado {ts})"
            )
    else:
        ui.info("Nenhum peer P2P registado. Usa /p2pligar para adicionar.")

    print()
    if peers_keyring:
        ui.info(f"Identidades P2P confiadas ({len(peers_keyring)}):")
        for peer, info in peers_keyring.items():
            confirmado = "confirmado" if info.get("confirmado", True) else "pendente"
            autenticacao = "sig" if info.get("cartao_assinado") else "sig-"
            pki = "PKI" if info.get("certificado_validado") else "PKI-"
            fp = formatar_fingerprint_peer(info.get("fingerprint", ""))
            print(f"    {ui.negrito(peer):32}  {confirmado:10}  {autenticacao:4}  {pki:4}  {fp}")
    else:
        ui.info("Nenhuma identidade P2P importada. Usa /p2pimportar para confiar num peer.")

    # Pendentes
    password_cache = getattr(estado, "_password_cache", None)
    if isinstance(password_cache, str) and password_cache:
        limpar_pendentes_expirados(
            estado.user_id,
            password=password_cache,
            ttl_segundos=P2P_OUTBOX_TTL_SEGUNDOS,
        )
    pendentes = contar_pendentes(estado.user_id, password=password)
    print()
    if pendentes:
        total = sum(pendentes.values())
        ui.aviso(f"Mensagens pendentes ({total}):")
        for peer, n in pendentes.items():
            print(f"    {peer}: {n}")
    else:
        ui.info("Sem mensagens pendentes na caixa de saída P2P.")

    metricas = carregar_metricas(estado.user_id, password=password)
    print()
    if metricas:
        ui.info("Métricas locais de retransmissão:")
        for peer, dados in metricas.items():
            tentativas = int(dados.get("tentativas", 0))
            sucessos = int(dados.get("sucessos", 0))
            falhas = int(dados.get("falhas", 0))
            entregues = int(dados.get("entregues", 0))
            motivo = str(dados.get("ultimo_motivo", "") or "-")
            print(
                f"    {ui.negrito(peer):32}  tent:{tentativas:3}  ok:{sucessos:3}"
                f"  falha:{falhas:3}  env:{entregues:3}  ultimo:{motivo}"
            )
    else:
        ui.info("Sem métricas de retransmissão registadas ainda.")

    # Cartão de identidade
    print()
    pares = chaves_pub_locais(estado)
    if pares:
        sign_b64, dh_b64 = pares
        ui.info("O teu cartão de identidade P2P (partilha com peers):")
        print(f"    user_id  : {ui.negrito(estado.user_id)}")
        print(f"    sign_pub : {sign_b64}")
        print(f"    dh_pub   : {dh_b64}")

    print()
    return True


def cmd_p2ppendentes(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Lista todas as mensagens P2P pendentes, com detalhes.

    Uso: /p2ppendentes [peer]
    """
    _verificar_autenticado(estado)

    filtro = args[0] if args else None
    password = _password_do_estado(estado)
    pendentes = contar_pendentes(estado.user_id, password=password)

    if not pendentes:
        ui.info("Sem mensagens P2P pendentes.")
        return True

    peers = [filtro] if filtro and filtro in pendentes else list(pendentes.keys())
    ui.cabecalho_secao("Mensagens P2P pendentes")
    limpar_pendentes_expirados(
        estado.user_id,
        filtro,
        password=password,
        ttl_segundos=P2P_OUTBOX_TTL_SEGUNDOS,
    )

    for peer in peers:
        msgs = carregar_pendentes(estado.user_id, peer, password=password)
        print(f"  {ui.negrito(peer)} ({len(msgs)} mensagem/ns):")
        for m in msgs:
            ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(m.get("ts", 0)))
            env = m.get("envelope", {})
            entry_id = m.get("id", "?")[:8]
            sender = env.get("sender", "?")
            print(f"    [{ts}] ID:{entry_id}…  de:{sender}")
        print()

    ui.info("Para cancelar uma mensagem pendente: /p2pcancelar <peer> <id_curto>")
    return True


def cmd_p2pexportar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Exporta o cartão de identidade P2P (chaves públicas) para partilha fora-de-banda.

    Uso: /p2pexportar
    """
    _verificar_autenticado(estado)

    pares = chaves_pub_locais(estado)
    if not pares:
        ui.erro_ui("Chaves locais não disponíveis. Faz /login primeiro.")
        return True

    sign_b64, dh_b64 = pares
    no = getattr(estado, "_p2p_no", None)
    porto = no.porto if no and no.activo else 0
    try:
        cert_dict = _carregar_certificado_local_para_cartao(estado.user_id, sign_b64, dh_b64)
    except ValueError as exc:
        ui.erro_publico(str(exc), ERRO_IDENTIDADE_INVALIDA)
        return True

    bloco = {
        "versao": 2,
        "user_id": estado.user_id,
        "sign_pub": sign_b64,
        "dh_pub": dh_b64,
        "porto_p2p": porto,
        "ts": int(time.time()),
        "fingerprint": calcular_fingerprint_peer(sign_b64, dh_b64),
        "certificado": cert_dict,
    }
    bloco["sig_p2p"] = _assinar_cartao_p2p(bloco, estado)
    texto = json.dumps(bloco, ensure_ascii=False, separators=(",", ":"))

    print()
    print(ui._cor("─── INÍCIO CARTÃO P2P ───", ui.CIANO))
    print(texto)
    print(ui._cor("─── FIM CARTÃO P2P ───", ui.CIANO))
    print()
    ui.info(f"Fingerprint P2P: {formatar_fingerprint_peer(calcular_fingerprint_peer(sign_b64, dh_b64))}")
    ui.info("Cartão assinado pela tua identidade principal e acompanhado do certificado PKI.")
    if porto == 0:
        ui.aviso(
            "Nó P2P inactivo: o cartão foi exportado com porto_p2p=0.\n"
            "  Usa /p2parrancar e exporta novamente para incluir uma porta de escuta real."
        )
    ui.info("Partilha este bloco com o peer. Ele importa com /p2pimportar <json>")
    return True


def cmd_p2pimportar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Importa as chaves de um peer fora-de-banda (sem servidor).

    Modos:
        /p2pimportar <json_bloco>
        /p2pimportar <user> <sign_b64> <dh_b64> [host] [porto]
    """
    _verificar_autenticado(estado)

    if not args:
        ui.erro_ui(
            "Uso: /p2pimportar <json> "
            "ou /p2pimportar <user> <sign_b64> <dh_b64> [host] [porto]"
        )
        return True

    from common.crypto import b64_para_pub_ed25519, b64_para_pub_x25519
    from client.p2p.p2p_keyring import guardar_chave_peer

    # Modo 1: bloco JSON completo
    if args[0].startswith("{"):
        raw = " ".join(args)
        try:
            bloco = json.loads(raw)
        except json.JSONDecodeError as exc:
            ui.erro_publico(str(exc), ERRO_PEDIDO_INVALIDO)
            return True
        peer_id  = bloco.get("user_id")
        sign_b64 = bloco.get("sign_pub")
        dh_b64   = bloco.get("dh_pub")
        host     = bloco.get("host")
        porto    = bloco.get("porto_p2p", 0)
    else:
        # Modo 2: campos individuais
        if len(args) < 3:
            ui.erro_ui("Uso: /p2pimportar <user> <sign_b64> <dh_b64> [host] [porto]")
            return True
        peer_id  = args[0]
        sign_b64 = args[1]
        dh_b64   = args[2]
        host     = args[3] if len(args) > 3 else None
        try:
            porto = int(args[4]) if len(args) > 4 else 0
        except ValueError:
            ui.erro_ui("Porto tem de ser um inteiro.")
            return True

    if not all(isinstance(v, str) and v for v in (peer_id, sign_b64, dh_b64)):
        ui.erro_ui("Campos obrigatórios em falta (user_id, sign_pub, dh_pub).")
        return True

    try:
        sp = b64_para_pub_ed25519(sign_b64)
        dp = b64_para_pub_x25519(dh_b64)
    except Exception as exc:
        ui.erro_publico(str(exc), ERRO_IDENTIDADE_INVALIDA)
        return True

    bloco_importado = bloco if args[0].startswith("{") else {
        "user_id": peer_id,
        "sign_pub": sign_b64,
        "dh_pub": dh_b64,
        "host": host,
        "porto_p2p": porto,
    }
    try:
        cartao_assinado, certificado_validado, avisos_cartao = _validar_cartao_p2p_importado(
            bloco_importado,
            peer_id,
            sign_b64,
            dh_b64,
        )
    except ValueError as exc:
        ui.erro_publico(str(exc), ERRO_PEDIDO_INVALIDO)
        return True

    if cartao_assinado:
        ui.ok("Assinatura do cartão P2P validada.")
    if certificado_validado:
        ui.ok(f"Certificado PKI de '{peer_id}' validado pela CA.")
    for aviso in avisos_cartao:
        ui.aviso(aviso)

    fingerprint = calcular_fingerprint_peer(sign_b64, dh_b64)
    password = _password_do_estado(estado)
    entrada_existente = carregar_chave_peer(estado.user_id, peer_id, password=password)
    if entrada_existente is not None:
        mesmas_chaves = (
            entrada_existente.get("sign_pub") == sign_b64
            and entrada_existente.get("dh_pub") == dh_b64
        )
        if mesmas_chaves and entrada_existente.get("confirmado", True):
            ui.info(
                "Identidade P2P já conhecida; fingerprint previamente confirmada: "
                f"{formatar_fingerprint_peer(fingerprint)}"
            )
        else:
            confirmou = _confirmar_fingerprint_visual(
                peer_id,
                fingerprint,
                host=host,
                porto=porto,
                fingerprint_antigo=entrada_existente.get("fingerprint"),
            )
            if not confirmou:
                ui.aviso("Importação cancelada; mantive a identidade P2P anterior sem alterações.")
                return True
    else:
        confirmou = _confirmar_fingerprint_visual(peer_id, fingerprint, host=host, porto=porto)
        if not confirmou:
            ui.aviso("Importação cancelada; o peer não ficou marcado como confiado.")
            return True

    guardar_chave_peer(
        estado.user_id,
        peer_id,
        sign_b64,
        dh_b64,
        fonte="p2p" if args[0].startswith("{") else "manual",
        cartao_assinado=cartao_assinado,
        certificado_validado=certificado_validado,
        password=password,
    )
    estado.pub_sign[peer_id] = sp
    estado.pub_dh[peer_id]   = dp

    if host and porto:
        registar_endereco(estado.user_id, peer_id, host, porto, password=password)
        ui.ok(f"Peer '{peer_id}' importado com endereço {host}:{porto}.")
    else:
        ui.ok(f"Peer '{peer_id}' importado (sem endereço P2P — só via servidor ou /p2pligar).")

    ui.info(f"Fingerprint confirmada: {formatar_fingerprint_peer(fingerprint)}")
    ui.info(f"Já podes enviar mensagens com: /p2pmsg {peer_id} <texto>")
    return True


def cmd_p2parrancar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Arranca o nó P2P de escuta neste cliente.

    Uso: /p2parrancar [porto]
    Se porto=0 (ou omitido), o sistema escolhe uma porta livre.
    """
    _verificar_autenticado(estado)

    no_existente = getattr(estado, "_p2p_no", None)
    if no_existente and no_existente.activo:
        ui.aviso(f"Nó P2P já activo na porta {no_existente.porto}.")
        return True

    from client.p2p.p2p_node import NoP2P
    from client.p2p.p2p_retransmissor import RetransmissorP2P

    porto = 0
    if args:
        try:
            porto = int(args[0])
        except ValueError:
            ui.erro_ui("Porto tem de ser um inteiro.")
            return True

    def _handler_push_p2p(mensagem: dict[str, Any]) -> bool:
        handler = getattr(estado, "_p2p_handler_push", None)
        if handler:
            return bool(handler(mensagem))
        remetente = mensagem.get("remetente", "?")
        print(f"\n  [P2P directo] {remetente}: (nova mensagem)")
        print("> ", end="", flush=True)
        return False

    def _handler_handshake_p2p(mensagem: dict[str, Any]) -> dict[str, Any]:
        remetente = mensagem.get("remetente")
        if not isinstance(remetente, str) or not estado.user_id:
            return {"tipo": "p2p_hello_ack", "ok": False}
        par = obter_chaves_peer(estado, stub, remetente)
        if par is None:
            return {"tipo": "p2p_hello_ack", "ok": False}
        sign_pub_remetente, _ = par
        ok, remetente_validado, nonce_c = validar_hello_p2p(
            mensagem,
            sign_pub_peer=sign_pub_remetente,
            destinatario_esperado=estado.user_id,
        )
        if not ok or remetente_validado is None or nonce_c is None:
            return {"tipo": "p2p_hello_ack", "ok": False}
        return responder_hello_p2p(
            estado=estado,
            remetente=remetente_validado,
            nonce_c=nonce_c,
        )

    no = NoP2P(
        handler_push=_handler_push_p2p,
        porto=porto,
        handler_handshake=_handler_handshake_p2p,
    )
    porto_real = no.iniciar()
    estado._p2p_no = no  # type: ignore[attr-defined]

    retrans = RetransmissorP2P(estado, stub)
    retrans.iniciar()
    estado._p2p_retrans = retrans  # type: ignore[attr-defined]

    ui.ok(f"Nó P2P activo — a escutar na porta {porto_real}")
    ui.info(
        "Partilha o teu IP e esta porta com os peers para receberem mensagens directas.\n"
        "  Exporta o teu cartão de identidade com: /p2pexportar"
    )
    return True


def cmd_p2pparar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Para o nó P2P de escuta.

    Uso: /p2pparar
    """
    no = getattr(estado, "_p2p_no", None)
    if not no or not no.activo:
        ui.aviso("Nó P2P não está activo.")
        return True
    no.parar()
    retrans = getattr(estado, "_p2p_retrans", None)
    if retrans:
        retrans.parar()
    ui.ok("Nó P2P parado.")
    return True


def cmd_p2pcancelar(estado: EstadoCliente, stub: StubServidor, args: list[str]) -> bool:
    """Cancela uma mensagem P2P pendente.

    Uso: /p2pcancelar <peer> <id_curto>
    """
    if len(args) < 2:
        ui.erro_ui("Uso: /p2pcancelar <peer> <id_curto>")
        return True
    _verificar_autenticado(estado)
    password = _password_do_estado(estado)

    peer     = args[0]
    id_curto = args[1]
    pendentes = carregar_pendentes(estado.user_id, peer, password=password)
    encontrado = False
    for m in pendentes:
        entry_id = m.get("id", "")
        if entry_id.startswith(id_curto):
            remover_pendente(estado.user_id, peer, entry_id)
            ui.ok(f"Mensagem {entry_id[:8]}… cancelada.")
            encontrado = True
            break
    if not encontrado:
        ui.erro_ui(f"Não encontrei mensagem com ID '{id_curto}' para '{peer}'.")
    return True
