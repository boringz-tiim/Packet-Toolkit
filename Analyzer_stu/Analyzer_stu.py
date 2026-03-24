import sys, os
from PySide6.QtWidgets import QApplication, QPushButton, QComboBox, QLineEdit, QTableWidget, QHeaderView, \
    QTableWidgetItem, QStackedWidget
from PySide6.QtUiTools import QUiLoader
from PySide6.QtCore import QFile, QIODevice, Signal, QObject
from PySide6.QtGui import QIcon
from scapy.all import *
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP
import threading

ui_path = r"D:\EditorAnalyzer_stu\Analyzer_stu\Analyzer_stu.ui"
icon_path = r"D:\EditorAnalyzer_stu\Analyzer_stu\Analyzer_icon.ico"
stop_receiving = threading.Event()


# 创建一个信号类
class Communicate(QObject):
    packet_received = Signal(str, str, str, int, str)  # protocol, src, dst, length, info


class MainWindow:
    def __init__(self):
        # 创建信号对象
        self.comm = Communicate()
        # 连接信号到槽函数
        self.comm.packet_received.connect(self.addCatchListRow)
        self.load_ui()

    def load_ui(self):
        loader = QUiLoader()
        file = QFile(ui_path)
        file.open(QIODevice.ReadOnly)
        self.window = loader.load(file)
        file.close()

        # 获取控件
        self.protocolCombo = self.window.findChild(QComboBox, "protocolCombo")
        self.filterEdit = self.window.findChild(QLineEdit, "filterEdit")
        self.startButtonWidget = self.window.findChild(QStackedWidget, "startButtonWidget")
        self.ALLStartButton = self.window.findChild(QPushButton, "ALLStartButton")
        self.EtherStartButton = self.window.findChild(QPushButton, "EtherStartButton")
        self.ARPStartButton = self.window.findChild(QPushButton, "ARPStartButton")
        self.IPStartButton = self.window.findChild(QPushButton, "IPStartButton")
        self.UDPStartButton = self.window.findChild(QPushButton, "UDPStartButton")
        self.TCPStartButton = self.window.findChild(QPushButton, "TCPStartButton")
        self.stopButton = self.window.findChild(QPushButton, "stopButton")
        self.clearButton = self.window.findChild(QPushButton, "clearButton")
        self.packetTable = self.window.findChild(QTableWidget, "packetTable")

        # 设置表格
        self.protocolCombo.setCurrentIndex(0)
        self.startButtonWidget.setCurrentIndex(0)
        self.window.setWindowTitle("网络数据包抓包工具")
        self.window.setWindowIcon(QIcon(icon_path))
        self.packetTable.setColumnCount(6)
        self.packetTable.setHorizontalHeaderLabels(["序号", "协议", "源地址", "目的地址", "长度", "信息"])
        self.packetTable.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)

        # 绑定信号槽
        self.ALLStartButton.clicked.connect(lambda: self.startButtonClicked("ALL"))
        self.EtherStartButton.clicked.connect(lambda: self.startButtonClicked("Ether"))
        self.ARPStartButton.clicked.connect(lambda: self.startButtonClicked("ARP"))
        self.TCPStartButton.clicked.connect(lambda: self.startButtonClicked("TCP"))
        self.UDPStartButton.clicked.connect(lambda: self.startButtonClicked("UDP"))
        self.IPStartButton.clicked.connect(lambda: self.startButtonClicked("IP"))
        self.stopButton.clicked.connect(self.stopButtonClicked)
        self.clearButton.clicked.connect(self.clearButtonClicked)
        self.protocolCombo.currentIndexChanged.connect(self.onChanged)

    def onChanged(self, index):
        self.startButtonWidget.setCurrentIndex(index)

    def startButtonClicked(self, type):
        stop_receiving.clear()

        t = threading.Thread(target=self.receivePacketThread, args=(type,))
        t.daemon = True
        t.start()
        print(f"开始捕获 {type} 数据包...")
        def stopButtonClicked(self):
            stop_receiving.set()
            print("停止捕获")

    def stopButtonClicked(self):
        stop_receiving.set()

        print("停止捕获")

    def clearButtonClicked(self):
        self.packetTable.setRowCount(0)
        print("已清空表格")

    def receivePacketThread(self, type):
        from scapy.all import sniff

        # 固定使用 WiFi 网卡
        iface = "WLAN"
        print("使用网卡:", iface)

        try:
            while not stop_receiving.is_set():
                sniff(
                    iface=iface,
                    prn=lambda p: self.packetToShow(p, type),
                    store=False,
                    timeout=1  # 每秒检查一次停止标志
                )
        except Exception as e:
            print(f"抓包出错: {e}")

    def packetToShow(self, packet, type):
        # 根据选择的类型过滤数据包
        if type == "Ether" and Ether not in packet:
            return
        elif type == "ARP" and ARP not in packet:
            return
        elif type == "IP" and IP not in packet:
            return
        elif type == "UDP" and UDP not in packet:
            return
        elif type == "TCP" and TCP not in packet:
            return
        # type == "ALL" 时不过滤

        length = len(packet)

        # 判断协议类型 - 严格按照选择的类型显示
        name = type  # 直接使用选择的类型名称

        # 提取源和目的地址
        src = ""
        dst = ""

        if type == "TCP" and TCP in packet:
            if IP in packet:
                src = f"{packet[IP].src}:{packet[TCP].sport}"
                dst = f"{packet[IP].dst}:{packet[TCP].dport}"
            else:
                src = f"Port:{packet[TCP].sport}"
                dst = f"Port:{packet[TCP].dport}"

        elif type == "UDP" and UDP in packet:
            if IP in packet:
                src = f"{packet[IP].src}:{packet[UDP].sport}"
                dst = f"{packet[IP].dst}:{packet[UDP].dport}"
            else:
                src = f"Port:{packet[UDP].sport}"
                dst = f"Port:{packet[UDP].dport}"

        elif type == "ARP" and ARP in packet:
            src = packet[ARP].psrc if packet[ARP].psrc else packet[ARP].hwsrc
            dst = packet[ARP].pdst if packet[ARP].pdst else packet[ARP].hwdst

        elif type == "IP" and IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst

        elif type == "Ether" and Ether in packet:
            src = packet[Ether].src
            dst = packet[Ether].dst

        elif type == "ALL":
            # ALL模式下自动识别
            if TCP in packet:
                name = "TCP"
                if IP in packet:
                    src = f"{packet[IP].src}:{packet[TCP].sport}"
                    dst = f"{packet[IP].dst}:{packet[TCP].dport}"
            elif UDP in packet:
                name = "UDP"
                if IP in packet:
                    src = f"{packet[IP].src}:{packet[UDP].sport}"
                    dst = f"{packet[IP].dst}:{packet[UDP].dport}"
            elif ARP in packet:
                name = "ARP"
                src = packet[ARP].psrc if packet[ARP].psrc else packet[ARP].hwsrc
                dst = packet[ARP].pdst if packet[ARP].pdst else packet[ARP].hwdst
            elif IP in packet:
                name = "IP"
                src = packet[IP].src
                dst = packet[IP].dst
            elif Ether in packet:
                name = "Ether"
                src = packet[Ether].src
                dst = packet[Ether].dst
            else:
                name = "Unknown"

        # 处理空地址
        if not src:
            src = "Unknown"
        if not dst:
            dst = "Unknown"

        info = self.formatReceiveInfo(packet, name, src, dst)

        # 发射信号
        self.comm.packet_received.emit(name, src, dst, length, info)
        print(f"[{name}] {src} -> {dst} (长度:{length})")
    def formatReceiveInfo(self, pkt, protocolName, src, dst):
        # 格式化详细信息
        lines = []
        lines.append(f"{protocolName} : {src} -> {dst}")
        # 添加更多信息
        try:
            if TCP in pkt:
                lines.append(f"TCP Flags: {pkt[TCP].flags}")
            elif UDP in pkt:
                lines.append(f"UDP Length: {len(pkt[UDP])}")
            elif ARP in pkt:
                op = "Request" if pkt[ARP].op == 1 else "Reply" if pkt[ARP].op == 2 else str(pkt[ARP].op)
                lines.append(f"ARP {op}")
            elif IP in pkt:
                lines.append(f"IP TTL: {pkt[IP].ttl} Protocol: {pkt[IP].proto}")
        except:
            pass

        return "\n".join(lines)

    def addCatchListRow(self, protocolName, src, dst, length, info):
        """在主线程中更新表格"""
        row = self.packetTable.rowCount()
        self.packetTable.insertRow(row)

        self.packetTable.setItem(row, 0, QTableWidgetItem(str(row + 1)))
        self.packetTable.setItem(row, 1, QTableWidgetItem(protocolName))
        self.packetTable.setItem(row, 2, QTableWidgetItem(src))
        self.packetTable.setItem(row, 3, QTableWidgetItem(dst))
        self.packetTable.setItem(row, 4, QTableWidgetItem(str(length)))
        self.packetTable.setItem(row, 5, QTableWidgetItem(info))

        # 自动滚动到底部
        self.packetTable.scrollToBottom()

        # 可选：调整行高
        self.packetTable.resizeRowToContents(row)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = MainWindow()
    w.window.show()
    sys.exit(app.exec())