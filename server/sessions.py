"""Sessões online (opcional)."""

from __future__ import annotations

import socket
import threading


class Sessions:
	"""Registo thread-safe de utilizadores online."""

	def __init__(self) -> None:
		self._lock = threading.Lock()
		self._user_to_sock: dict[str, socket.socket] = {}
		self._sock_to_user: dict[int, str] = {}

	def bind(self, user_id: str, sock: socket.socket) -> None:
		"""Associa um utilizador a um socket (login)."""
		with self._lock:
			antigo = self._user_to_sock.get(user_id)
			if antigo is not None:
				self._sock_to_user.pop(id(antigo), None)
			self._user_to_sock[user_id] = sock
			self._sock_to_user[id(sock)] = user_id

	def user_of_socket(self, sock: socket.socket) -> str | None:
		"""Devolve o user_id associado ao socket, ou None."""
		with self._lock:
			return self._sock_to_user.get(id(sock))

	def socket_of(self, user_id: str) -> socket.socket | None:
		"""Devolve o socket do utilizador, ou None se offline."""
		with self._lock:
			return self._user_to_sock.get(user_id)

	def unbind_socket(self, sock: socket.socket) -> str | None:
		"""Remove a associação do socket e devolve o user_id (ou None)."""
		with self._lock:
			user_id = self._sock_to_user.pop(id(sock), None)
			if user_id is not None:
				self._user_to_sock.pop(user_id, None)
			return user_id

	def list_users(self) -> list[str]:
		"""Devolve lista ordenada de utilizadores online."""
		with self._lock:
			return sorted(self._user_to_sock.keys())
