import tkinter as tk
from tkinter import messagebox
from tkinter.ttk import Progressbar
from threading import Thread
import socket
import ipaddress
import time

class NetworkPortScannerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network and Port Scanner")
        self.geometry("600x457")  # Smaller window size
        self.resizable(False, False)  # Fixed window size
        self.config(bg="#1e1e1e")
        self.create_widgets()

    def create_widgets(self):
        self.title_label = tk.Label(self, text="Network and Port Scanner", font=("Helvetica", 16, "bold"), fg="#00FF00", bg="#1e1e1e")
        self.title_label.pack(pady=5)

        self.ip_label = tk.Label(self, text="Enter IP Range:", font=("Helvetica", 12), fg="#00FF00", bg="#1e1e1e")
        self.ip_label.pack(pady=3)
        self.ip_entry = tk.Entry(self, font=("Helvetica", 12), width=25)
        self.ip_entry.pack(pady=3)

        self.port_label = tk.Label(self, text="Enter Port(s):", font=("Helvetica", 12), fg="#00FF00", bg="#1e1e1e")
        self.port_label.pack(pady=3)
        self.port_entry = tk.Entry(self, font=("Helvetica", 12), width=25)
        self.port_entry.pack(pady=3)

        self.port_type_label = tk.Label(self, text="Select Common Port Types:", font=("Helvetica", 12), fg="#00FF00", bg="#1e1e1e")
        self.port_type_label.pack(pady=3)
        self.port_type_var = tk.StringVar(value="Custom")
        self.port_options = ["Custom", "HTTP (80, 8080)", "FTP (21, 22)", "SSH (22)", "SMTP (25, 587)", "DNS (53)"]
        self.port_menu = tk.OptionMenu(self, self.port_type_var, *self.port_options)
        self.port_menu.config(font=("Helvetica", 12), bg="#007acc", fg="#ffffff")
        self.port_menu.pack(pady=3)

        self.scan_label = tk.Label(self, text="Select Scan Type:", font=("Helvetica", 12), fg="#00FF00", bg="#1e1e1e")
        self.scan_label.pack(pady=3)
        self.scan_type_var = tk.StringVar(value="SYN")
        self.scan_options = ["SYN", "ACK", "Xmas", "FIN", "NULL"]
        self.scan_menu = tk.OptionMenu(self, self.scan_type_var, *self.scan_options)
        self.scan_menu.config(font=("Helvetica", 12), bg="#007acc", fg="#ffffff")
        self.scan_menu.pack(pady=3)

        self.progress = Progressbar(self, orient="horizontal", length=350, mode="determinate")
        self.progress.pack(pady=5)

        self.scan_button = tk.Button(self, text="Start Scan", font=("Helvetica", 14, "bold"), bg="#007acc", fg="#ffffff", activebackground="#005f99", command=self.start_scan)
        self.scan_button.pack(pady=5)

        self.results_text = tk.Text(self, font=("Courier", 10), bg="#333333", fg="#00FF00", height=10, width=65)
        self.results_text.pack(pady=5)

    def start_scan(self):
        ip_range = self.ip_entry.get().strip()
        port_input = self.port_entry.get().strip()
        scan_type = self.scan_type_var.get().strip()

        if not ip_range or not port_input:
            messagebox.showerror("Error", "Please enter a valid IP range and port")
            return

        self.results_text.delete("1.0", tk.END)
        self.results_text.insert(tk.END, f"Starting {scan_type} Scan...\n")
        self.progress['value'] = 0

        Thread(target=self.scan_network, args=(ip_range, port_input, scan_type)).start()

    def scan_network(self, ip_range, port_input, scan_type):
        try:
            ip_parts = ip_range.split("-")
            ip_start = ipaddress.ip_address(ip_parts[0].strip())
            ip_end = ipaddress.ip_address(ip_parts[1].strip()) if len(ip_parts) > 1 else ip_start
            
            if ip_start > ip_end:
                self.results_text.insert(tk.END, "Error: Start IP must be smaller than End IP.\n")
                return

            ports = self.parse_ports(port_input)
            total_tasks = len(ports) * (int(ip_end) - int(ip_start) + 1)
            completed_tasks = 0

            for ip in range(int(ip_start), int(ip_end) + 1):
                ip_str = str(ipaddress.ip_address(ip))
                for port in ports:
                    self.scan_ports(ip_str, port, scan_type)
                    completed_tasks += 1
                    self.progress['value'] = int((completed_tasks / total_tasks) * 100)
                    self.update_idletasks()

            self.results_text.insert(tk.END, "\nScanning Complete!\n")

        except ValueError:
            self.results_text.insert(tk.END, "Invalid IP or Port format.\n")

    def parse_ports(self, port_input):
        ports = []
        try:
            for part in port_input.split(","):
                if "-" in part:
                    start, end = map(int, part.split("-"))
                    ports.extend(range(start, end + 1))
                else:
                    ports.append(int(part))
        except ValueError:
            ports = [1024]
        return ports

    def scan_ports(self, ip, port, scan_type):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)  # Increased timeout
        try:
            result = sock.connect_ex((ip, port))
            status = "Open" if result == 0 else "Closed"
            self.results_text.insert(tk.END, f"IP {ip} - Port {port}: {status}\n")
        except Exception as e:
            self.results_text.insert(tk.END, f"Error scanning port {port}: {e}\n")
        finally:
            sock.close()

if __name__ == "__main__":
    app = NetworkPortScannerApp()
    app.mainloop()
