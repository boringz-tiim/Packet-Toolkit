import sys, os
from datetime import datetime
from PySide6.QtWidgets import QApplication, QStackedWidget, QRadioButton, QPushButton, QLineEdit, QTextEdit, \
    QTableWidget, QTableWidgetItem, QMessageBox, QDialog, QComboBox
from PySide6.QtUiTools import QUiLoader
from PySide6.QtCore import QFile, QIODevice
from PySide6.QtGui import QIcon
from scapy.all import *
from scapy.layers.inet import in4_chksum, ICMP
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP
import re
import ipaddress

ui_path = r"D:\EditorAnalyzer_stu\Editor_stu\Editor_stu.ui" # 此处应填入自己的.ui文件的路径
icon_path = r"D:\EditorAnalyzer_stu\Editor_stu\Editor_icon.ico" # 此处应填入自己的.ico文件的路径

class MainWindow:
    def __init__(self):
        self.load_ui()
        self.bind_signals()


    def load_ui(self):
        # 此函数用于加载UI界面，仅保留少数控件以作示范，需在.ui文件中补充全部所需控件，自行学习完成
        loader = QUiLoader()
        file = QFile(ui_path)

        file.open(QIODevice.ReadOnly)
        self.window = loader.load(file)
        file.close()

        # 此处是QStackedWidget控件，用于放置不同数据包的payload，QStackedWidget控件的用法自行学习
        self.parameterSet = self.window.findChild(QStackedWidget, "parameterSet")

        self.EtherradioButton = self.window.findChild(QRadioButton, "EtherradioButton")
        # 以下按照EtherradioButton的控件获取形式获取其他radioButton的控件
        self.ARPradioButton=self.window.findChild(QRadioButton, "ARPradioButton")
        self.IPradioButton=self.window.findChild(QRadioButton, "IPradioButton")
        self.UDPradioButton=self.window.findChild(QRadioButton, "UDPradioButton")
        self.TCPradioButton=self.window.findChild(QRadioButton, "TCPradioButton")
        # 此处是QStackedWidget控件，用于放置不同数据包的发送按钮，QStackedWidget控件的用法自行学习
        self.sendButtonSet = self.window.findChild(QStackedWidget, "sendButtonSet")
        self.EtherSendButton = self.window.findChild(QPushButton, "EtherSendButton")
        # 以下按照EtherSendButton的控件获取形式获取其他SendButton的控件
        self.ARPSendButton = self.window.findChild(QPushButton, "ARPSendButton")
        self.IPSendButton = self.window.findChild(QPushButton, "IPSendButton")
        self.TCPSendButton=self.window.findChild(QPushButton, "TCPSendButton")
        self.UDPSendButton=self.window.findChild(QPushButton, "UDPSendButton")
        self.parameterSet.setCurrentIndex(0)
        self.sendButtonSet.setCurrentIndex(0)
        self.EtherradioButton.setChecked(True)

        self.EtherdstMACEdit = self.window.findChild(QLineEdit, "EtherdstMACEdit")
        self.EthersrcMACEdit = self.window.findChild(QLineEdit, "EthersrcMACEdit")
        self.EtherpayloadEdit = self.window.findChild(QLineEdit, "EtherpayloadEdit")
        self.EthersendCountEdit = self.window.findChild(QLineEdit, "EthersendCountEdit")
        self.EtherdstMACEdit.setText("FF:FF:FF:FF:FF:FF")
        self.EthersrcMACEdit.setText("00:00:00:00:00:00")
        self.EtherpayloadEdit.setText("12345678")
        self.EthersendCountEdit.setText("10")

        # 以下按照Ether数据包的控件获取形式、默认数据填充形式，补充完成ARP数据包
        self.ARPdstIPEdit = self.window.findChild(QLineEdit, "ARPdstIPEdit")
        self.ARPsrcIPEdit = self.window.findChild(QLineEdit, "ARPsrcIPEdit")
        self.ARPtypeCombo = self.window.findChild(QComboBox, "ARPtypeCombo")
        self.ARPsendCountEdit = self.window.findChild(QLineEdit, "ARPsendCountEdit")
        self.ARPsrcMACEdit = self.window.findChild(QLineEdit, "ARPsrcMACEdit")
        self.ARPdstIPEdit.setText("192.168.1.1")
        self.ARPsrcIPEdit.setText("192.168.1.100")
        self.ARPtypeCombo.setCurrentIndex(0)
        self.ARPsendCountEdit.setText("10")
        self.ARPsrcMACEdit.setText("00:11:22:33:44:55")
        # 以下按照Ether数据包的控件获取形式、默认数据填充形式，补充完成IP数据包
        self.IPdstIPEdit = self.window.findChild(QLineEdit, "IPdstIPEdit")
        self.IPsrcIPEdit = self.window.findChild(QLineEdit, "IPsrcIPEdit")
        self.IPttlEdit = self.window.findChild(QLineEdit, "IPttlEdit")
        self.IPprotocolCombo = self.window.findChild(QComboBox, "IPprotocolCombo")
        self.IPpayloadEdit = self.window.findChild(QLineEdit, "IPpayloadEdit")
        self.IPsendCountEdit = self.window.findChild(QLineEdit, "IPsendCountEdit")
        self.IPdstIPEdit.setText("8.8.8.8")
        self.IPsrcIPEdit.setText("192.168.1.100")
        self.IPttlEdit.setText("64")
        self.IPprotocolCombo.setCurrentIndex(0)  # 0=ICMP, 1=TCP, 2=UDP
        self.IPpayloadEdit.setText("")
        self.IPsendCountEdit.setText("3")
        # 以下按照Ether数据包的控件获取形式、默认数据填充形式，补充完成UDP数据包
        self.UDPdstIPEdit = self.window.findChild(QLineEdit, "UDPdstIPEdit")
        self.UDPsrcIPEdit = self.window.findChild(QLineEdit, "UDPsrcIPEdit")
        self.UDPdstPortEdit = self.window.findChild(QLineEdit, "UDPdstPortEdit")
        self.UDPsrcPortEdit = self.window.findChild(QLineEdit, "UDPsrcPortEdit")
        self.UDPpayloadEdit = self.window.findChild(QLineEdit, "UDPpayloadEdit")
        self.UDPsendCountEdit = self.window.findChild(QLineEdit, "UDPsendCountEdit")
        self.UDPdstIPEdit.setText("8.8.8.8")
        self.UDPsrcIPEdit.setText("192.168.1.100")
        self.UDPdstPortEdit.setText("53")  # DNS服务默认端口
        self.UDPsrcPortEdit.setText("70")
        self.UDPpayloadEdit.setText("")
        self.UDPsendCountEdit.setText("3")
        # 以下按照Ether数据包的控件获取形式、默认数据填充形式，补充完成TCP数据包
        self.TCPdstIPEdit = self.window.findChild(QLineEdit, "TCPdstIPEdit")
        self.TCPsrcIPEdit = self.window.findChild(QLineEdit, "TCPsrcIPEdit")
        self.TCPdstPortEdit = self.window.findChild(QLineEdit, "TCPdstPortEdit")
        self.TCPsrcPortEdit = self.window.findChild(QLineEdit, "TCPsrcPortEdit")
        self.TCPpayloadEdit = self.window.findChild(QLineEdit, "TCPpayloadEdit")
        self.TCPsendCountEdit = self.window.findChild(QLineEdit, "TCPsendCountEdit")
        self.TCPdstIPEdit.setText("8.8.8.8")
        self.TCPsrcIPEdit.setText("192.168.1.100")
        self.TCPdstPortEdit.setText("80")
        self.TCPsrcPortEdit.setText("80")
        self.TCPpayloadEdit.setText("")
        self.TCPsendCountEdit.setText("3")
        # 这里用于放置发送结果控件、发送历史控件

        self.window.setWindowTitle("网络数据包发送工具")
        self.window.setWindowIcon(QIcon(icon_path))

        # 此处可以使用代码形式进行对界面的颜色、样式填充，也可以在.ui文件中设置，自行学习
        #获取新添加的控件
        self.sendResultEdit=self.window.findChild(QTextEdit, "sendResultEdit")
        self.sendResultEdit.setReadOnly(True)
        self.sendResultEdit.setPlaceholderText("发送结果将显示在这里")
        self.sendHistoryTable=self.window.findChild(QTableWidget,"sendHistoryTable")
        if self.sendHistoryTable:
            self.sendHistoryTable.setColumnCount(5)
            self.sendHistoryTable.setHorizontalHeaderLabels(["时间","协议","目的地址","状态","次数"])
            from PySide6.QtWidgets import QHeaderView
            self.sendHistoryTable.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)

    def bind_signals(self):
        # 此函数用于绑定信号槽功能，即点击不同按钮响应不同的操作，仅保留发送Ether包以作示范，需补充完成剩余类型数据包
        self.EtherradioButton.toggled.connect(lambda checked: checked and self.parameterSet.setCurrentIndex(0))
        self.EtherradioButton.toggled.connect(lambda checked: checked and self.sendButtonSet.setCurrentIndex(0))
        self.EtherSendButton.clicked.connect(self.EtherSendButtonClicked)

        self.ARPradioButton.toggled.connect(lambda checked: checked and self.parameterSet.setCurrentIndex(1))
        self.ARPradioButton.toggled.connect(lambda checked: checked and self.sendButtonSet.setCurrentIndex(1))
        self.ARPSendButton.clicked.connect(self.ARPSendButtonClicked)

        self.IPradioButton.toggled.connect(lambda  checked: checked and self.parameterSet.setCurrentIndex(2))
        self.IPradioButton.toggled.connect(lambda checked: checked and self.sendButtonSet.setCurrentIndex(2))
        self.IPSendButton.clicked.connect(self.IPSendButtonClicked)

        self.UDPradioButton.toggled.connect(lambda checked: checked and self.parameterSet.setCurrentIndex(3))
        self.UDPradioButton.toggled.connect(lambda checked: checked and self.sendButtonSet.setCurrentIndex(3))
        self.UDPSendButton.clicked.connect(self.UDPSendButtonClicked)

        self.TCPradioButton.toggled.connect(lambda  checked: checked and self.parameterSet.setCurrentIndex(4))
        self.TCPradioButton.toggled.connect(lambda checked: checked and self.sendButtonSet.setCurrentIndex(4))
        self.TCPSendButton.clicked.connect(self.TCPSendButtonClicked)



    def EtherSendButtonClicked(self):
        # 此函数用于响应Ether数据包发送按钮，完成Ether数据包的封装发送功能，保留此函数以作示范
        dstMAC = self.EtherdstMACEdit.text()        #目的MAC地址
        srcMAC = self.EthersrcMACEdit.text()        #源MAC地址
        EtherPayload = self.EtherpayloadEdit.text()
        EtherSendCount = int(self.EthersendCountEdit.text().strip())

        # 此处判断是否为合法MAC地址，相应函数功能在后面补充完成
        if not self.isValidMac(dstMAC):
            QMessageBox.critical(self.window, "输入错误", "目的MAC地址格式不合法\n示例：FF:FF:FF:FF:FF:FF")
            self.EtherdstMACEdit.setFocus()
            return

        if not self.isValidMac(srcMAC):
            QMessageBox.critical(self.window, "输入错误", "源MAC地址格式不合法\n示例：FF:FF:FF:FF:FF:FF")
            self.EthersrcMACEdit.setFocus()
            return
            #Ether()创建MAC帧层
        dstMAC = dstMAC.lower()
        srcMAC = srcMAC.lower()
        ether = Ether(dst = dstMAC, src = srcMAC) / EtherPayload
        print(ether.show())
        #循环发送MAC帧
        for i in range(EtherSendCount):
            sendp(ether)

        text = self.formatSendResult(ether, "MAC帧", dstMAC)
        # 此处需添加相应方法将发送结果的格式化文本填入发送结果控件
        current_time=datetime.now().strftime("%H:%M:%S")
        result_text=f"[{current_time}] 发送完成\n{text}\n{'='*50}\n"
            #追加到现有内容
        self.sendResultEdit.append(result_text)
        # 此处需添加相应方法将发送历史填入发送历史控件
        status="成功"
        self.addHistoryRow("MAC帧",dstMAC,status,str(EtherSendCount))
    def ARPSendButtonClicked(self):
        # 此函数用于响应ARP数据包发送按钮，完成ARP数据包的封装发送功能，参照Ether数据包的封装发送完成此函数
        dstIP=self.ARPdstIPEdit.text()
        sendCount=int(self.ARPsendCountEdit.text().strip())
        srcIP=self.ARPsrcIPEdit.text()
        srcMAC=self.ARPsrcMACEdit.text()
        op_type=self.ARPtypeCombo.currentIndex()
        #验证是否是合法ip
        if not self.isValidIp(dstIP):
            QMessageBox.critical(self.window,"输入错误","目的IP地址格式不合法")
            self.ARPdstIPEdit.setFocus()
            return
        if not self.isValidIp(srcIP):
            QMessageBox.critical(self.window,"输入错误","源IP地址格式不合法")
            self.ARPsrcIPEdit.setFocus()
            return

        if not self.isValidMac(srcMAC):
            QMessageBox.critical(self.window,"输入错误","源MAC地址格式不合法")
            self.ARPsrcMACEdit.setFocus()
            return
        srcMAC = srcMAC.lower()
        op_value=1 if op_type==0 else 2
        op_name="请求" if op_type==0 else "响应"

        arp=ARP(
            op=op_value,
            pdst=dstIP,
            psrc=srcIP,
            hwsrc=srcMAC,
            hwdst="00:00:00:00:00:00"
        )
        #ARP请求,广播发送
        if op_type == 0:

            packet=Ether(dst="ff:ff:ff:ff:ff:ff")/arp
        else:
            arp.hwdst="ff:ff:ff:ff:ff:ff"
            packet=Ether(dst="ff:ff:ff:ff:ff:ff")/arp
            print(f"ARP数据包详情:")
            print(packet.show())

        #verbose默认值为true 设置为false避免控制台输出太多
        for i in range(sendCount):
            sendp(packet,verbose=False)

        text=self.formatSendResult(packet,f"ARP {op_name}",dstIP)
        current_time=datetime.now().strftime("%H:%M:%S")
        result_text = f"[{current_time}] 发送 {sendCount} 次ARP{op_name}包\n{text}\n{'='*50}\n"

        self.sendResultEdit.append(result_text)
        status = "成功"
        self.addHistoryRow(f"ARP {op_name}", dstIP, status, str(sendCount))
        # 具体的ARP数据包封装方式参照PPT

    def IPSendButtonClicked(self):
        # 此函数用于响应IP数据包发送按钮，完成IP数据包的封装发送功能，参照Ether数据包的封装发送完成此函数
        # 具体的IP数据包封装方式参照PPT
        dstIP = self.IPdstIPEdit.text().strip()    #目的IP
        srcIP = self.IPsrcIPEdit.text().strip()
        ttl = int(self.IPttlEdit.text().strip())
        protocol_index = self.IPprotocolCombo.currentIndex()  # 0=ICMP, 1=TCP, 2=UDP
        payload = self.IPpayloadEdit.text().strip()
        sendCount = int(self.IPsendCountEdit.text().strip())
        #验证IP合法
        if not self.isValidIp(dstIP):
            QMessageBox.critical(self.window, "输入错误", "目的IP地址格式不合法\n示例：192.168.1.1")
            self.IPdstIPEdit.setFocus()
            return

        if not self.isValidIp(srcIP):
            QMessageBox.critical(self.window, "输入错误", "源IP地址格式不合法\n示例：192.168.1.100")
            self.IPsrcIPEdit.setFocus()
            return
        #验证TTL范围
        if ttl<1 or ttl>255:
            QMessageBox.critical(self.window,"输入错误","TTL范围应在1到255之间")
            self.IPttlEdit.setFocus()
            return
        #验证发送次数
        if sendCount<1:
            QMessageBox.critical(self.window,"输入错误","发送次数至少为1")
            self.IPsendCountEdit.setFocus()
            return

        protocol_names = ["ICMP", "TCP", "UDP"]
        protocol_name = protocol_names[protocol_index]
            #构造IP层
        ip=IP(src=srcIP, dst=dstIP,ttl=ttl)
        if protocol_index==0:
            if payload:
                packet=ip/ICMP()/payload
            else:
                packet=ip/ICMP()


        elif protocol_index == 1:  # TCP
            # TCP需要端口，使用默认端口80,web服务器的HTTP服务端口
            dst_port = 80
            src_port = random.randint(1024, 65535)
            if payload:
                packet = ip / TCP(sport=src_port, dport=dst_port) / payload
            else:
                packet=ip/TCP(sport=src_port, dport=dst_port)

        else:  # UDP (index=2)
                # UDP需要端口，使用默认端口53,DNS服务
                dst_port = 53
                src_port = random.randint(1024, 65535)
                if payload:
                    packet = ip / UDP(sport=src_port, dport=dst_port) / payload
                else:
                    packet = ip / UDP(sport=src_port, dport=dst_port)


        print(f"IP{protocol_name}数据包详情:")
        print(packet.show())

        for i in range(sendCount):
            send(packet,verbose=False)

        text = self.formatSendResult(packet, f"IP {protocol_name}", dstIP)
        current_time = datetime.now().strftime("%H:%M:%S")
        result_text = f"[{current_time}] 发送 {sendCount} 次IP{protocol_name}包\n{text}\n{'='*50}\n"

        self.sendResultEdit.append(result_text)

            # 添加发送历史
        status = "成功"
        self.addHistoryRow(f"IP {protocol_name}", dstIP, status, str(sendCount))

        # 显示成功提示
        QMessageBox.information(self.window, "发送成功",
                                f"成功发送 {sendCount} 个IP{protocol_name}包\n目标IP: {dstIP}")

    def TCPSendButtonClicked(self):
        dstIP = self.TCPdstIPEdit.text().strip()
        srcIP = self.TCPsrcIPEdit.text().strip()
        dstPort = int(self.TCPdstPortEdit.text().strip())
        srcPort = int(self.TCPsrcPortEdit.text().strip())
        payload = self.TCPpayloadEdit.text().strip()
        sendCount = int(self.TCPsendCountEdit.text().strip())
        # 此函数用于响应TCP数据包发送按钮，完成TCP数据包的封装发送功能，参照Ether数据包的封装发送完成此函数
        # 具体的TCP数据包封装方式参照PPT
        if not self.isValidIp(dstIP):
            QMessageBox.critical(self.window,"输入错误","目的IP格式不正确")
            self.TCPdstIPEdit.setFocus()
            return
        if not self.isValidIp(srcIP):
            QMessageBox.critical(self.window,"输入错误","源IP格式不正确")
            self.TCPsrcIPEdit.setFocus()
            return
            # 验证端口范围
        if not (1 <= dstPort <= 65535):
                QMessageBox.critical(self.window, "输入错误", "目的端口范围应为1-65535")
                self.TCPdstPortEdit.setFocus()
                return

        if not (1 <= srcPort <= 65535):
                QMessageBox.critical(self.window, "输入错误", "源端口范围应为1-65535")
                self.TCPsrcPortEdit.setFocus()
                return

            # 验证发送次数
        if sendCount < 1:
                QMessageBox.critical(self.window, "输入错误", "发送次数至少为1")
                self.TCPsendCountEdit.setFocus()
                return
        if payload:
            packet=IP(dst=dstIP,src=srcIP)/TCP(sport=srcPort,dport=dstPort)/payload
        else:
            packet=IP(dst=dstIP,src=srcIP)/TCP(sport=srcPort,dport=dstPort)

           # packet=IP(bytes(packet))
        print("数据包详情")
        print(packet.show())
        for i in range(sendCount):
            send(packet,verbose=False)
        text = self.formatSendResult(packet, "TCP", f"{dstIP}:{dstPort}")
        current_time = datetime.now().strftime("%H:%M:%S")
        result_text = f"[{current_time}] 发送 {sendCount} 次TCP包\n{text}\n{'=' * 50}\n"
        self.sendResultEdit.append(result_text)
        # 添加发送历史
        status = "成功"
        self.addHistoryRow("TCP", f"{dstIP}:{dstPort}", status, str(sendCount))

        # 显示成功提示
        QMessageBox.information(self.window, "发送成功",
                                f"成功发送 {sendCount} 个TCP包\n目标: {dstIP}:{dstPort}")

    def UDPSendButtonClicked(self):
        # 此函数用于响应UDP数据包发送按钮，完成UDP数据包的封装发送功能，参照Ether数据包的封装发送完成此函数
        # 具体的UDP数据包封装方式参照PPT
        dstIP = self.UDPdstIPEdit.text().strip()
        srcIP = self.UDPsrcIPEdit.text().strip()
        dstPort = int(self.UDPdstPortEdit.text().strip())
        srcPort = int(self.UDPsrcPortEdit.text().strip())
        payload = self.UDPpayloadEdit.text().strip()
        sendCount = int(self.UDPsendCountEdit.text().strip())
        if not self.isValidIp(dstIP):
            QMessageBox.critical(self.window,"输入错误","目的IP输入格式不正确")
            self.UDPdstIPEdit.setFocus()
            return
        if not self.isValidIp(srcIP):
            QMessageBox.critical(self.window,"输入错误","源IP输入格式不正确")
            self.UDPsrcIPEdit.setFocus()
            return
        if not (1<=dstPort <= 65535):
            QMessageBox.critical(self.window,"输入错误","目的端口应在1到65535之间")
            self.UDPdstPortEdit.setFocus()
            return
        if not (1<=srcPort <= 65535):
            QMessageBox.critical(self.window,"输入错误","源端口应在1到65535之间")
            self.UDPsrcPortEdit.setFocus()
            return
        if payload:
            # 有负载数据
            packet = IP(dst=dstIP, src=srcIP) / UDP(sport=srcPort, dport=dstPort) / payload
        else:
            # 无负载数据
            packet = IP(dst=dstIP, src=srcIP) / UDP(sport=srcPort, dport=dstPort)

        print("UDP数据包详情")
        print(packet.show())

        for i in range(sendCount):
            send(packet,verbose=False)
        text = self.formatSendResult(packet, "UDP", f"{dstIP}:{dstPort}")
        current_time = datetime.now().strftime("%H:%M:%S")
        result_text = f"[{current_time}] 发送 {sendCount} 次UDP包\n{text}\n{'=' * 50}\n"
        self.sendResultEdit.append(result_text)
        # 添加发送历史
        status = "成功"
        self.addHistoryRow("UDP", f"{dstIP}:{dstPort}", status, str(sendCount))

        # 显示成功提示
        QMessageBox.information(self.window, "发送成功",
                                f"成功发送 {sendCount} 个UDP包\n目标: {dstIP}:{dstPort}")



    def formatSendResult(self, pkt, protocolName, dst):
        # 此函数用于格式化发送结果文本，将文本放入发送结果控件，仅保留Ether数据包格式，补充完成剩余类型
        ts = datetime.now().strftime("%H:%M:%S")
        lines = []
        lines.append(f"发送 {protocolName} 到 {dst}:")
        lines.append("")
        lines.append(f"数据包摘要：{pkt.summary()}")
        lines.append("")
        lines.append("详细信息：")

        # Ether
        if Ether in pkt:
            lines.append(f"源MAC: {pkt[Ether].src}")
            lines.append(f"目的MAC: {pkt[Ether].dst}")

        # ARP
        if ARP in pkt:
            lines.append(f"源MAC: {pkt[ARP].hwsrc}")
            lines.append(f"目的MAC: {pkt[ARP].hwdst}")
            lines.append(f"源IP:{pkt[ARP].psrc}")
            lines.append(f"目的IP：{pkt[ARP].pdst}")
            op_name="请求" if pkt[ARP].op==1 else "响应"
            lines.append(f"操作类型:{op_name}")
            lines.append(" ")



        # IP
        if IP in pkt:
            lines.append(f"  源IP: {pkt[IP].src}")
            lines.append(f"  目的IP: {pkt[IP].dst}")
            lines.append(f"  TTL: {pkt[IP].ttl}")
            #协议类型
            proto = pkt[IP].proto
            proto_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, str(proto))
            lines.append(f"  协议: {proto_name} ({proto})")
            lines.append(f"  总长度: {pkt[IP].len} 字节")
            lines.append("")

        # TCP/UDP ports
        if TCP in pkt:
            lines.append(f"  源端口: {pkt[TCP].sport}")
            lines.append(f"  目的端口: {pkt[TCP].dport}")

            # TCP标志位
            flags = []
            if pkt[TCP].flags.S:
                flags.append("SYN")
            if pkt[TCP].flags.A:
                flags.append("ACK")
            if pkt[TCP].flags.F:
                flags.append("FIN")
            if pkt[TCP].flags.R:
                flags.append("RST")
            if pkt[TCP].flags.P:
                flags.append("PSH")
            if pkt[TCP].flags.U:
                flags.append("URG")

            flags_str = " | ".join(flags) if flags else "无"
            lines.append(f"  标志位: {flags_str}")
            lines.append(f"  序列号: {pkt[TCP].seq}")
            lines.append(f"  确认号: {pkt[TCP].ack}")
            lines.append(f"  窗口大小: {pkt[TCP].window}")
            if pkt[TCP].chksum is not None:
                lines.append(f"  校验和: 0x{pkt[TCP].chksum:04x}")
            else:
                lines.append(f"  校验和: (自动计算)")
            lines.append("")

        if UDP in pkt:

            lines.append(f"  源端口: {pkt[UDP].sport}")
            lines.append(f"  目的端口: {pkt[UDP].dport}")
            lines.append(f"  长度: {pkt[UDP].len} 字节")
            if pkt[UDP].chksum is not None:
                lines.append(f"  校验和: 0x{pkt[UDP].chksum:04x}")
            else:
                lines.append(f"  校验和: (自动计算)")
            lines.append("")

        return "\n".join(lines)

    def addHistoryRow(self, protocolName, dst, status, count):
        # 此函数用于将相应的发送历史填入发送历史控件
        table = self.sendHistoryTable
        row = table.rowCount()
        table.insertRow(row)

        now = datetime.now().strftime("%H:%M:%S")
        table.setItem(row, 0, QTableWidgetItem(now))
        table.setItem(row, 1, QTableWidgetItem(protocolName))
        table.setItem(row, 2, QTableWidgetItem(dst))
        table.setItem(row, 3, QTableWidgetItem(status))
        table.setItem(row, 4, QTableWidgetItem(count))

    def isValidMac(self, MAC):
         #^要求从头开始，$要求到结尾结束
        pattern1 = re.compile(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')
        pattern2 = re.compile(r'^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$')
        pattern3 = re.compile(r'^[0-9A-Fa-f]{12}$')
        return bool(pattern1.match(MAC) or pattern2.match(MAC) or pattern3.match(MAC))

    def isValidIp(self, IP):
        # 此函数用于判断是否是合法IP地址，自行学习补充
        try:
            ipaddress.ip_address(IP)
            return True
        except ValueError:
            return False



app = QApplication(sys.argv)
w = MainWindow()
w.window.show()
sys.exit(app.exec())

