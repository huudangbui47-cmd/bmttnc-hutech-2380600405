import os
import sys
import socket
import threading
from datetime import datetime

import PyQt5
os.environ['QT_QPA_PLATFORM_PLUGIN_PATH'] = os.path.join(
    os.path.dirname(PyQt5.__file__), 'Qt5', 'plugins', 'platforms'
)

from PyQt5.QtCore import Qt, pyqtSignal, QObject
from PyQt5.QtGui import QFont, QTextCursor
from PyQt5.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QMessageBox,
    QGroupBox,
)

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad


def encrypt_message(key, message):
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode('utf-8'), AES.block_size))
    return cipher.iv + ciphertext


def decrypt_message(key, encrypted_message):
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_message.decode('utf-8')


class ChatSignals(QObject):
    connected = pyqtSignal(str)
    disconnected = pyqtSignal(str)
    message_received = pyqtSignal(str)
    error_occurred = pyqtSignal(str)


class AesRsaChatWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.client_socket = None
        self.aes_key = None
        self.client_name = ""
        self.is_connected = False
        self.signals = ChatSignals()

        self._init_ui()
        self._connect_signals()

    def _init_ui(self):
        self.setWindowTitle("Lab 04 - AES & RSA Encrypted Chat Client")
        self.resize(680, 540)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setSpacing(10)
        main_layout.setContentsMargins(14, 14, 14, 14)

        # Title
        title_label = QLabel("AES & RSA ENCRYPTED SOCKET CHAT")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_label.setAlignment(Qt.AlignCenter)
        main_layout.addWidget(title_label)

        # Connection settings group
        conn_group = QGroupBox("Thông tin kết nối")
        conn_layout = QHBoxLayout(conn_group)

        conn_layout.addWidget(QLabel("Host:"))
        self.txt_host = QLineEdit("localhost")
        self.txt_host.setMaximumWidth(110)
        conn_layout.addWidget(self.txt_host)

        conn_layout.addWidget(QLabel("Port:"))
        self.txt_port = QLineEdit("12345")
        self.txt_port.setMaximumWidth(65)
        conn_layout.addWidget(self.txt_port)

        conn_layout.addWidget(QLabel("Tên:"))
        self.txt_name = QLineEdit()
        self.txt_name.setPlaceholderText("VD: Alice")
        conn_layout.addWidget(self.txt_name)

        self.btn_connect = QPushButton("Kết nối")
        self.btn_connect.setMinimumWidth(110)
        conn_layout.addWidget(self.btn_connect)

        main_layout.addWidget(conn_group)

        # Status & AES Session Key bar
        status_layout = QHBoxLayout()
        self.lbl_status = QLabel("Trạng thái: Chưa kết nối")
        self.lbl_status.setStyleSheet("color: #666; font-weight: bold;")
        status_layout.addWidget(self.lbl_status)

        status_layout.addStretch()

        self.lbl_aes_key = QLabel("AES Key: (chưa trao đổi)")
        self.lbl_aes_key.setStyleSheet("color: #444; font-family: Consolas, monospace;")
        status_layout.addWidget(self.lbl_aes_key)
        main_layout.addLayout(status_layout)

        # Chat history box
        self.txt_chat = QTextEdit()
        self.txt_chat.setReadOnly(True)
        self.txt_chat.setFont(QFont("Segoe UI", 10))
        self.txt_chat.setPlaceholderText("Tin nhắn mã hóa AES-128 sẽ hiển thị tại đây...")
        main_layout.addWidget(self.txt_chat, stretch=1)

        # Message input row
        input_layout = QHBoxLayout()
        self.txt_message = QLineEdit()
        self.txt_message.setPlaceholderText("Nhập tin nhắn và nhấn Enter để gửi...")
        self.txt_message.setEnabled(False)
        input_layout.addWidget(self.txt_message, stretch=1)

        self.btn_send = QPushButton("Gửi")
        self.btn_send.setMinimumWidth(90)
        self.btn_send.setEnabled(False)
        input_layout.addWidget(self.btn_send)

        main_layout.addLayout(input_layout)

    def _connect_signals(self):
        self.btn_connect.clicked.connect(self.toggle_connection)
        self.btn_send.clicked.connect(self.send_message)
        self.txt_message.returnPressed.connect(self.send_message)
        self.txt_name.returnPressed.connect(self.toggle_connection)

        self.signals.connected.connect(self._on_connected)
        self.signals.disconnected.connect(self._on_disconnected)
        self.signals.message_received.connect(self._on_message_received)
        self.signals.error_occurred.connect(self._on_error)

    def _append_chat(self, text, color="#222222", italic=False):
        timestamp = datetime.now().strftime("%H:%M:%S")
        escaped = (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        style = f"color: {color};"
        if italic:
            style += " font-style: italic;"
        html = f'<span style="color:#888;">[{timestamp}]</span> <span style="{style}">{escaped}</span>'
        self.txt_chat.append(html)
        self.txt_chat.moveCursor(QTextCursor.End)

    def toggle_connection(self):
        if self.is_connected:
            self.disconnect_from_server(send_exit=True)
            return

        host = self.txt_host.text().strip()
        port_text = self.txt_port.text().strip()
        name = self.txt_name.text().strip()

        if not name:
            QMessageBox.warning(self, "Thiếu thông tin", "Vui lòng nhập tên của bạn trước khi kết nối!")
            self.txt_name.setFocus()
            return

        try:
            port = int(port_text)
        except ValueError:
            QMessageBox.warning(self, "Port không hợp lệ", "Port phải là một số nguyên (VD: 12345).")
            return

        self.client_name = name
        self._set_connecting_state(True)
        self._append_chat(f"Đang kết nối tới {host}:{port} và tạo khóa RSA-2048...", color="#666666", italic=True)

        thread = threading.Thread(
            target=self._connect_worker,
            args=(host, port, name),
            daemon=True,
        )
        thread.start()

    def _set_connecting_state(self, connecting):
        self.txt_host.setEnabled(not connecting)
        self.txt_port.setEnabled(not connecting)
        self.txt_name.setEnabled(not connecting)
        self.btn_connect.setEnabled(not connecting)
        if connecting:
            self.lbl_status.setText("Trạng thái: Đang kết nối & trao đổi khóa...")
            self.lbl_status.setStyleSheet("color: #d97706; font-weight: bold;")

    def _connect_worker(self, host, port, name):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((host, port))

            # Generate client RSA-2048 key pair
            client_key = RSA.generate(2048)

            # Receive server's public key
            server_pub_bytes = sock.recv(2048)
            if not server_pub_bytes:
                raise ConnectionError("Server đóng kết nối khi gửi public key.")
            RSA.import_key(server_pub_bytes)

            # Send client's public key to server
            sock.send(client_key.publickey().export_key(format='PEM'))

            # Receive encrypted AES key from server
            encrypted_aes_key = sock.recv(2048)
            if not encrypted_aes_key:
                raise ConnectionError("Server đóng kết nối khi gửi AES key.")

            # Decrypt AES key using client's private RSA key
            cipher_rsa = PKCS1_OAEP.new(client_key)
            aes_key = cipher_rsa.decrypt(encrypted_aes_key)

            # Send client name encrypted with AES
            sock.send(encrypt_message(aes_key, name))

            self.client_socket = sock
            self.aes_key = aes_key
            self.is_connected = True
            self.signals.connected.emit(aes_key.hex())

            # Start receive loop in this background thread
            self._receive_loop()
        except Exception as e:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            self.signals.error_occurred.emit(str(e))

    def _receive_loop(self):
        while self.is_connected and self.client_socket is not None:
            try:
                encrypted_message = self.client_socket.recv(1024)
                if not encrypted_message:
                    break
                decrypted_message = decrypt_message(self.aes_key, encrypted_message)
                self.signals.message_received.emit(decrypted_message)
            except (ConnectionAbortedError, ConnectionResetError, OSError):
                break
            except Exception as e:
                self.signals.message_received.emit(f"[System] Lỗi giải mã: {e}")
                break

        if self.is_connected:
            self.signals.disconnected.emit("Mất kết nối với server.")

    def _on_connected(self, aes_hex):
        self.btn_connect.setText("Ngắt kết nối")
        self.btn_connect.setEnabled(True)
        self.txt_message.setEnabled(True)
        self.btn_send.setEnabled(True)
        self.txt_message.setFocus()

        self.lbl_status.setText(f"Trạng thái: Đã kết nối ({self.client_name})")
        self.lbl_status.setStyleSheet("color: #16a34a; font-weight: bold;")
        self.lbl_aes_key.setText(f"AES Key: {aes_hex}")
        self._append_chat(
            f"Kết nối thành công với tên '{self.client_name}'. Trao đổi khóa RSA + AES hoàn tất!",
            color="#15803d",
            italic=True,
        )

    def _on_message_received(self, message):
        if message.startswith("[System]"):
            self._append_chat(message, color="#6b7280", italic=True)
        else:
            self._append_chat(message, color="#111827")

    def _on_error(self, error_msg):
        self.is_connected = False
        self.client_socket = None
        self.aes_key = None

        self.txt_host.setEnabled(True)
        self.txt_port.setEnabled(True)
        self.txt_name.setEnabled(True)
        self.btn_connect.setText("Kết nối")
        self.btn_connect.setEnabled(True)
        self.txt_message.setEnabled(False)
        self.btn_send.setEnabled(False)

        self.lbl_status.setText("Trạng thái: Kết nối thất bại")
        self.lbl_status.setStyleSheet("color: #dc2626; font-weight: bold;")
        self.lbl_aes_key.setText("AES Key: (chưa trao đổi)")
        self._append_chat(f"Lỗi kết nối: {error_msg}", color="#dc2626", italic=True)
        QMessageBox.critical(self, "Lỗi kết nối", f"Không thể kết nối tới server:\n{error_msg}")

    def _on_disconnected(self, reason):
        self.disconnect_from_server(send_exit=False, reason=reason)

    def disconnect_from_server(self, send_exit=True, reason="Đã ngắt kết nối."):
        was_connected = self.is_connected
        self.is_connected = False

        if self.client_socket is not None:
            if send_exit and self.aes_key is not None:
                try:
                    self.client_socket.send(encrypt_message(self.aes_key, "exit"))
                except OSError:
                    pass
            try:
                self.client_socket.close()
            except OSError:
                pass
            self.client_socket = None

        self.aes_key = None

        self.txt_host.setEnabled(True)
        self.txt_port.setEnabled(True)
        self.txt_name.setEnabled(True)
        self.btn_connect.setText("Kết nối")
        self.btn_connect.setEnabled(True)
        self.txt_message.setEnabled(False)
        self.btn_send.setEnabled(False)

        self.lbl_status.setText("Trạng thái: Chưa kết nối")
        self.lbl_status.setStyleSheet("color: #666; font-weight: bold;")
        self.lbl_aes_key.setText("AES Key: (chưa trao đổi)")

        if was_connected:
            self._append_chat(reason, color="#6b7280", italic=True)

    def send_message(self):
        if not self.is_connected or self.client_socket is None:
            return

        message = self.txt_message.text().strip()
        if not message:
            return

        self.txt_message.clear()

        if message.lower() == "exit":
            self.disconnect_from_server(send_exit=True, reason="Bạn đã thoát khỏi phòng chat.")
            return

        try:
            encrypted = encrypt_message(self.aes_key, message)
            self.client_socket.send(encrypted)
            self._append_chat(f"[Bạn ({self.client_name})]: {message}", color="#1d4ed8")
        except OSError as e:
            self._append_chat(f"Không thể gửi tin nhắn: {e}", color="#dc2626", italic=True)
            self.disconnect_from_server(send_exit=False, reason="Mất kết nối với server.")

    def closeEvent(self, event):
        if self.is_connected:
            self.disconnect_from_server(send_exit=True)
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = AesRsaChatWindow()
    window.show()
    sys.exit(app.exec_())
