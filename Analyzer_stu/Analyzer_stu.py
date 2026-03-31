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
        self.is_capturing = False  # 添加捕获状态标志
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
        self.filterEdit.setPlaceholderText("例如: 192.168 ")
        # 初始化按钮状态
        self.updateButtonState()

    def onChanged(self, index):
        self.startButtonWidget.setCurrentIndex(index)

    def updateButtonState(self):
        """更新按钮状态"""
        # 获取当前显示的按钮
        current_widget = self.startButtonWidget.currentWidget()
        if current_widget:
            current_button = current_widget.findChild(QPushButton)
            if current_button:
                current_button.setEnabled(not self.is_capturing)

        # 启用/禁用协议下拉框
        self.protocolCombo.setEnabled(not self.is_capturing)

        # 启用/禁用过滤条件输入框
        self.filterEdit.setEnabled(not self.is_capturing)

        # 启用/禁用停止按钮
        self.stopButton.setEnabled(self.is_capturing)

        # 清除按钮始终可用
        self.clearButton.setEnabled(True)

    def startButtonClicked(self, type):
        if self.is_capturing:
            print("已经在捕获中，请先停止")
            return

        stop_receiving.clear()

        # 保存用户过滤条件和协议类型
        user_filter = self.filterEdit.text().strip()
        self.current_user_filter = user_filter
        self.current_protocol = type

        # 不使用BPF过滤，全部在代码中过滤
        final_filter = None

        t = threading.Thread(target=self.receivePacketThread, args=(type, final_filter))
        t.daemon = True
        t.start()

        self.is_capturing = True
        self.updateButtonState()

        print(f"开始捕获数据包...")
        print(f"协议选择: {type}")
        if user_filter:
            print(f"用户过滤条件: {user_filter}")
        print("=" * 50)

    def build_bpf_filter(self, protocol, user_filter):
        """
        构建BPF过滤表达式
        protocol: 选择的协议 (ALL/Ether/ARP/IP/TCP/UDP)
        user_filter: 用户输入的过滤条件
        返回: BPF过滤字符串
        """
        # 协议到BPF表达式的映射
        protocol_bpf = {
            "ALL": None,
            "Ether": None,  # Ethernet没有统一的BPF过滤语法
            "ARP": "arp",
            "IP": "ip",
            "TCP": "tcp",
            "UDP": "udp"
        }

        protocol_filter = protocol_bpf.get(protocol)

        # 情况1: 没有用户过滤条件
        if not user_filter:
            return protocol_filter

        # 情况2: 有用户过滤条件
        if protocol_filter:
            # 协议选择优先，用 and 连接
            return f"{protocol_filter} and ({user_filter})"
        else:
            # 协议没有BPF过滤（如ALL或Ether），只使用用户条件
            return user_filter
    def stopButtonClicked(self):
        if not self.is_capturing:
            print("没有正在进行的捕获")
            return

        stop_receiving.set()

        # 重置捕获状态
        self.is_capturing = False
        self.updateButtonState()

        print("停止捕获")

    def clearButtonClicked(self):
        self.packetTable.setRowCount(0)
        print("已清空表格")

    def receivePacketThread(self, type, filter_text):
        from scapy.all import sniff

        # 固定使用 WiFi 网卡
        iface = "WLAN"
        print("使用网卡:", iface)
        if not filter_text:
            filter_text = None

        try:
            while not stop_receiving.is_set():
                sniff(
                    iface=iface,
                    prn=lambda p: self.packetToShow(p, type),
                    store=False,
                    timeout=1,  # 每秒检查一次停止标志
                    filter=filter_text
                )
        except Exception as e:
            print(f"抓包出错: {e}")
        finally:
            # 确保捕获结束后状态正确
            if self.is_capturing:
                self.is_capturing = False
                # 使用信号槽在主线程中更新UI
                from PySide6.QtCore import QMetaObject, Qt
                QMetaObject.invokeMethod(self, "updateButtonState", Qt.ConnectionType.QueuedConnection)

    def packetToShow(self, packet, type):
        """根据选择的协议类型筛选和显示数据包"""

        # 获取保存的过滤条件
        user_filter = getattr(self, 'current_user_filter', '')

        length = len(packet)
        name = ""
        src = ""
        dst = ""

        try:
            # ========== 第一步：按选择的协议筛选 ==========
            if type == "TCP":
                # 只显示TCP包
                if TCP in packet and IP in packet:
                    name = "TCP"
                    src = f"{packet[IP].src}"
                    dst = f"{packet[IP].dst}"
                else:
                    return  # 不是TCP包，直接跳过

            elif type == "UDP":
                # 只显示UDP包
                if UDP in packet and IP in packet:
                    name = "UDP"
                    src = f"{packet[IP].src}"
                    dst = f"{packet[IP].dst}"
                else:
                    return

            elif type == "ARP":
                # 只显示ARP包
                if ARP in packet:
                    name = "ARP"
                    src = packet[ARP].psrc if packet[ARP].psrc else packet[ARP].hwsrc
                    dst = packet[ARP].pdst if packet[ARP].pdst else packet[ARP].hwdst
                    if not src or not dst:
                        return
                else:
                    return

            elif type == "IP":
                # 只显示IP包
                if IP in packet:
                    # 进一步识别上层协议
                    if TCP in packet:
                        name = "TCP"
                        src = f"{packet[IP].src}"
                        dst = f"{packet[IP].dst}"
                    elif UDP in packet:
                        name = "UDP"
                        src = f"{packet[IP].src}"
                        dst = f"{packet[IP].dst}"
                    elif ICMP in packet:
                        name = "ICMP"
                        src = packet[IP].src
                        dst = packet[IP].dst
                    else:
                        name = "IP"
                        src = packet[IP].src
                        dst = packet[IP].dst
                else:
                    return

            elif type == "Ether":
                # 只显示以太网帧
                if Ether in packet:
                    name = "Ether"
                    src = packet[Ether].src
                    dst = packet[Ether].dst
                    if not src or not dst:
                        return
                else:
                    return

            elif type == "ALL":
                # 显示所有包，自动识别协议
                if TCP in packet and IP in packet:
                    name = "TCP"
                    src = f"{packet[IP].src}"
                    dst = f"{packet[IP].dst}"
                elif UDP in packet and IP in packet:
                    name = "UDP"
                    src = f"{packet[IP].src}"
                    dst = f"{packet[IP].dst}"
                elif ARP in packet:
                    name = "ARP"
                    src = packet[ARP].psrc if packet[ARP].psrc else packet[ARP].hwsrc
                    dst = packet[ARP].pdst if packet[ARP].pdst else packet[ARP].hwdst
                    if not src or not dst:
                        return
                elif IP in packet:
                    name = "IP"
                    src = packet[IP].src
                    dst = packet[IP].dst
                elif Ether in packet:
                    name = "Ether"
                    src = packet[Ether].src
                    dst = packet[Ether].dst
                else:
                    return
            else:
                return

            # 验证地址不为空
            if not src or not dst:
                return


            if user_filter:
                # 检查源地址、目的地址、信息中是否包含过滤条件
                match = False
                if user_filter.startswith('ip.src == '):
                    filter_ip = user_filter.replace('ip.src == ', '').strip()
                    if filter_ip in src:
                        match = True

                    # 支持 ip.dst == 8.8.8.8 格式
                elif user_filter.startswith('ip.dst == '):
                    filter_ip = user_filter.replace('ip.dst == ', '').strip()
                    if filter_ip in dst:
                        match = True

                    # 支持 ip.addr == 192.168.1.1 格式（源或目的）
                elif user_filter.startswith('ip.addr == '):
                    filter_ip = user_filter.replace('ip.addr == ', '').strip()
                    if filter_ip in src or filter_ip in dst:
                        match = True
                else:
                # 检查源地址
                    if user_filter in src:
                        match = True
                # 检查目的地址
                    elif user_filter in dst:
                        match = True
                    # 检查信息（如端口号等）
                    else:
                        # 将包的关键信息组合成字符串
                        info_str = f"{src} {dst}".lower()
                        if user_filter.lower() in info_str:
                            match = True

                if not match:
                    return  # 不匹配过滤条件，跳过

            info = self.formatReceiveInfo(packet, name, src, dst)

            # 发射信号显示
            self.comm.packet_received.emit(name, src, dst, length, info)
            # user_filter = getattr(self, 'current_user_filter', '')
            # if user_filter:
            #     # 调用过滤检查函数
            #     if not self.check_filter(packet, src, dst, user_filter):
            #         return  # 不匹配过滤条件，跳过
            #
            # info = self.formatReceiveInfo(packet, name, src, dst)
            #
            # # 发射信号显示
            # self.comm.packet_received.emit(name, src, dst, length, info)

        except Exception as e:
            # 解析出错就跳过
            pass

    def check_filter(self, packet, src, dst, user_filter):
        """模拟Wireshark显示过滤器"""
        if not user_filter:
            return True

        filter_str = user_filter.strip()

        # 支持 ip.src == xxx 格式
        if "ip.src ==" in filter_str or "ip.src==" in filter_str:
            if "ip.src ==" in filter_str:
                filter_ip = filter_str.split("ip.src ==")[1].strip()
            else:
                filter_ip = filter_str.split("ip.src==")[1].strip()

            # 检查是否是网段格式
            if '/' in filter_ip:
                try:
                    import ipaddress
                    filter_network = ipaddress.ip_network(filter_ip, strict=False)
                    src_ip = src.split(':')[0]
                    if ipaddress.ip_address(src_ip) in filter_network:
                        return True
                    else:
                        return False
                except:
                    return False
            else:
                if filter_ip in src:
                    return True
                else:
                    return False

        # 支持 ip.dst == xxx 格式
        elif "ip.dst ==" in filter_str or "ip.dst==" in filter_str:
            if "ip.dst ==" in filter_str:
                filter_ip = filter_str.split("ip.dst ==")[1].strip()
            else:
                filter_ip = filter_str.split("ip.dst==")[1].strip()

            if '/' in filter_ip:
                try:
                    import ipaddress
                    filter_network = ipaddress.ip_network(filter_ip, strict=False)
                    dst_ip = dst.split(':')[0]
                    if ipaddress.ip_address(dst_ip) in filter_network:
                        return True
                    else:
                        return False
                except:
                    return False
            else:
                if filter_ip in dst:
                    return True
                else:
                    return False

        # 支持 ip.addr == xxx 格式（源或目的）
        elif "ip.addr ==" in filter_str or "ip.addr==" in filter_str:
            if "ip.addr ==" in filter_str:
                filter_ip = filter_str.split("ip.addr ==")[1].strip()
            else:
                filter_ip = filter_str.split("ip.addr==")[1].strip()

            if '/' in filter_ip:
                try:
                    import ipaddress
                    filter_network = ipaddress.ip_network(filter_ip, strict=False)
                    src_ip = src.split(':')[0]
                    dst_ip = dst.split(':')[0]
                    if ipaddress.ip_address(src_ip) in filter_network or \
                            ipaddress.ip_address(dst_ip) in filter_network:
                        return True
                    else:
                        return False
                except:
                    return False
            else:
                if filter_ip in src or filter_ip in dst:
                    return True
                else:
                    return False

        # 支持 tcp.port == xxx 或 udp.port == xxx
        elif "tcp.port ==" in filter_str or "tcp.port==" in filter_str or \
                "udp.port ==" in filter_str or "udp.port==" in filter_str:
            if "tcp.port ==" in filter_str:
                filter_port = filter_str.split("tcp.port ==")[1].strip()
            elif "tcp.port==" in filter_str:
                filter_port = filter_str.split("tcp.port==")[1].strip()
            elif "udp.port ==" in filter_str:
                filter_port = filter_str.split("udp.port ==")[1].strip()
            else:
                filter_port = filter_str.split("udp.port==")[1].strip()

            src_port = src.split(':')[-1] if ':' in src else ''
            dst_port = dst.split(':')[-1] if ':' in dst else ''

            if filter_port in [src_port, dst_port]:
                return True
            else:
                return False

        # 支持 && 组合（且）
        elif "&&" in filter_str:
            filters = filter_str.split("&&")
            for f in filters:
                if not self.check_filter(packet, src, dst, f.strip()):
                    return False
            return True

        # 支持 || 组合（或）
        elif "||" in filter_str:
            filters = filter_str.split("||")
            for f in filters:
                if self.check_filter(packet, src, dst, f.strip()):
                    return True
            return False

        # 简单字符串匹配（原有功能）
        else:
            check_str = f"{src} {dst}".lower()
            return filter_str.lower() in check_str
    def formatReceiveInfo(self, pkt, protocolName, src, dst):
        """格式化详细信息"""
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