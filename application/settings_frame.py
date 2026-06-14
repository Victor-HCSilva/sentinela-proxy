import customtkinter as ctk
from tkinter import messagebox
from configs.settings import green_hexadecimal
from database import ConfigSessionLocal, Configuration, Theme


class SettingsFrame(ctk.CTkFrame):
    def __init__(self, master, controller=None):
        # Inicia o frame invisível que vai segurar os itens
        super().__init__(master, corner_radius=0, fg_color="transparent")

        self.controller = controller
        self.setup_ui()

    def setup_ui(self):
        # 1. FRAME DE OPÇÕES GERAIS (Topo)
        options_frame = ctk.CTkFrame(self)
        options_frame.pack(pady=10, padx=20, fill="x")

        # ===== CARREGAR CONFIG DO BANCO =====
        db = ConfigSessionLocal()
        config = db.query(Configuration).filter_by(id=1234).first()
        db.close()

        if config:
            traffic_value = config.traffic_visible
            theme_value = config.theme.value
        else:
            traffic_value = 100
            theme_value = "Dark"

        options_grid = ctk.CTkFrame(options_frame, fg_color="transparent")
        options_grid.pack(pady=15, padx=20, anchor="w")

        ctk.CTkLabel(options_grid, text="Tráfego visível:").grid(
            row=0, column=0, pady=10, padx=(0, 20), sticky="w"
        )

        self.traffic_entry = ctk.CTkEntry(options_grid, width=150)
        self.traffic_entry.grid(row=0, column=1, pady=10, sticky="w")
        self.traffic_entry.insert(0, str(traffic_value))

        ctk.CTkLabel(options_grid, text="Tema escuro:").grid(
            row=1, column=0, pady=10, padx=(0, 20), sticky="w"
        )

        self.theme_switch = ctk.CTkSwitch(
            options_grid, text="Ativado" if theme_value == "Dark" else "Desativado", 
            command=self._toggle_theme_state
        )
        self.theme_switch.grid(row=1, column=1, pady=10, sticky="w")
        if theme_value == "Dark":
            self.theme_switch.select()
        else:
            self.theme_switch.deselect()

        # Interceptação Global
        ctk.CTkLabel(options_grid, text="Interceptação Global:").grid(
            row=2, column=0, pady=10, padx=(0, 20), sticky="w"
        )

        self.intercept_switch = ctk.CTkSwitch(
            options_grid, text="Desativado", command=self._toggle_intercept_state
        )
        self.intercept_switch.grid(row=2, column=1, pady=10, sticky="w")
        
        if self.controller and hasattr(self.controller.core, "intercept_all"):
            if self.controller.core.intercept_all:
                self.intercept_switch.select()
                self.intercept_switch.configure(text="Ativado")
            else:
                self.intercept_switch.deselect()
                self.intercept_switch.configure(text="Desativado")

        ctk.CTkButton(
            options_grid,
            text="Confirmar alterações",
            fg_color=green_hexadecimal,
            command=self.apply_settings,
        ).grid(row=3, column=0, columnspan=2, pady=(20, 10), sticky="w")

    def _toggle_intercept_state(self):
        state = self.intercept_switch.get()
        if state:
            self.intercept_switch.configure(text="Ativado")
            if self.controller and hasattr(self.controller.core, "intercept_all"):
                self.controller.core.intercept_all = True
        else:
            self.intercept_switch.configure(text="Desativado")
            if self.controller and hasattr(self.controller.core, "intercept_all"):
                self.controller.core.intercept_all = False

    def _toggle_theme_state(self):
        state = self.theme_switch.get()
        if state:
            self.theme_switch.configure(text="Ativado")
            ctk.set_appearance_mode("dark")
        else:
            self.theme_switch.configure(text="Desativado")
            ctk.set_appearance_mode("light")

    def apply_settings(self):
        try:
            traffic = int(self.traffic_entry.get())
        except ValueError:
            messagebox.showerror("Erro", "Tráfego visível deve ser um número inteiro.")
            return

        theme_val = Theme.DARK if self.theme_switch.get() else Theme.LIGHT
        
        db = ConfigSessionLocal()
        try:
            config = db.query(Configuration).filter_by(id=1234).first()
            if not config:
                config = Configuration(id=1234)
                db.add(config)
            
            config.traffic_visible = traffic
            config.theme = theme_val
            db.commit()
            
            # Atualiza o core
            if self.controller and hasattr(self.controller, "core"):
                self.controller.core.load_configs()
            
            messagebox.showinfo("Sucesso", "Configurações aplicadas com sucesso!")
        except Exception as e:
            db.rollback()
            messagebox.showerror("Erro", f"Erro ao salvar configurações: {e}")
        finally:
            db.close()
