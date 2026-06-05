import ast
import json
import logging
from tkinter import messagebox
import customtkinter as ctk

logger = logging.getLogger(__name__)

class InterceptWindow(ctk.CTkToplevel):
    def __init__(self, master, flow_data, on_resume_callback):
        super().__init__(master)
        self.title(f"Interceptando: {flow_data.get('host', 'Desconhecido')}")
        self.geometry("800x600")
        self.attributes("-topmost", True)
        
        self.flow_data = flow_data
        self.on_resume_callback = on_resume_callback
        
        self.setup_ui()
        self.populate_data()

    def setup_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Tabs
        self.tabs = ctk.CTkTabview(self)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=10)

        self.headers_tab = self.tabs.add("Headers")
        self.body_tab = self.tabs.add("Body")

        # Headers Editor
        self.headers_text = ctk.CTkTextbox(self.headers_tab)
        self.headers_text.pack(fill="both", expand=True, padx=5, pady=5)

        # Body Editor
        self.body_text = ctk.CTkTextbox(self.body_tab)
        self.body_text.pack(fill="both", expand=True, padx=5, pady=5)

        # Action Buttons
        self.button_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.button_frame.pack(fill="x", padx=10, pady=(0, 10))

        self.send_btn = ctk.CTkButton(
            self.button_frame, 
            text="Enviar (Resume)", 
            command=self.on_send,
            fg_color="#27ae60",
            hover_color="#1e8449"
        )
        self.send_btn.pack(side="right", padx=5)

        self.cancel_btn = ctk.CTkButton(
            self.button_frame, 
            text="Cancelar (Fechar)", 
            command=self.destroy,
            fg_color="#c0392b",
            hover_color="#922b21"
        )
        self.cancel_btn.pack(side="right", padx=5)

    def populate_data(self):
        def decode_safe(data):
            if isinstance(data, bytes):
                return data.decode("utf-8", errors="ignore")
            return str(data).strip()

        headers_raw = self.flow_data.get("headers", "")
        headers_dict = {}

        if headers_raw:
            try:
                # Remove espaços em branco nas pontas para garantir o startswith
                headers_text = str(headers_raw).strip()
                
                # Procura por "Headers([" em qualquer lugar da string (caso haja lixo antes)
                start_idx = headers_text.find("Headers([")
                if start_idx != -1:
                    # Tenta extrair apenas a parte da lista: [(b'k', b'v'), ...]
                    # Pegamos do primeiro '[' até o último ']'
                    list_str = headers_text[headers_text.find("[") : headers_text.rfind("]") + 1]
                    try:
                        headers_list = ast.literal_eval(list_str)
                        for k, v in headers_list:
                            headers_dict[decode_safe(k)] = decode_safe(v)
                    except Exception as e:
                        logger.error(f"Erro no literal_eval: {e}")
                        # Fallback Regex se o literal_eval falhar na string cortada
                        import re
                        pattern = r"\(b?['\"](.*?)['\"],\s*b?['\"](.*?)['\"]\)"
                        matches = re.findall(pattern, list_str)
                        headers_dict = {m[0]: m[1] for m in matches}
                
                elif isinstance(headers_raw, dict):
                    headers_dict = {decode_safe(k): decode_safe(v) for k, v in headers_raw.items()}
                else:
                    try:
                        headers_dict = json.loads(headers_raw)
                    except:
                        # Se nada funcionar, vamos tentar o regex na string inteira antes de desistir
                        import re
                        pattern = r"\(b?['\"](.*?)['\"],\s*b?['\"](.*?)['\"]\)"
                        matches = re.findall(pattern, headers_text)
                        if matches:
                            headers_dict = {m[0]: m[1] for m in matches}
                        else:
                            headers_dict = {"valor_bruto": headers_text}
            except Exception as e:
                logger.error(f"Erro ao processar headers: {e}")
                headers_dict = {"erro": str(e), "original": str(headers_raw)}

        self.headers_text.delete("1.0", "end")
        self.headers_text.insert("1.0", json.dumps(headers_dict, indent=4))

        # Body (Processamento Robusto igual ao MonitorFrame)
        raw_payload = self.flow_data.get("payload", "")
        self.body_text.delete("1.0", "end")
        if isinstance(raw_payload, bytes):
            self.body_text.insert("1.0", raw_payload.decode("utf-8", errors="ignore"))
        else:
            self.body_text.insert("1.0", str(raw_payload))

    def on_send(self):
        headers_str = self.headers_text.get("1.0", "end-1c").strip()
        body = self.body_text.get("1.0", "end-1c")

        try:
            headers = json.loads(headers_str)
        except json.JSONDecodeError as e:
            messagebox.showerror(
                "Erro de Formato", 
                f"Os Headers devem estar em formato JSON válido.\n\nErro: {e}"
            )
            return

        flow_id = self.flow_data.get("flow_id")
        if flow_id:
            success = self.on_resume_callback(flow_id, headers, body)
            if success:
                self.destroy()
            else:
                messagebox.showerror("Erro", "Falha ao retomar o fluxo no núcleo de rede.")

