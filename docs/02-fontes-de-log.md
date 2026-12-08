# 2. Conectar as fontes de log

Use o IP da VM do Wazuh no lugar de `10.0.0.50`. A versão do agente precisa ser **igual ou menor** que a do servidor.

**Ordem recomendada:** controladores de domínio → firewall → hipervisores → servidores críticos → resto. Comece pelo que um invasor precisa tocar para dominar a rede.

## 2.1 Controladores de domínio (Active Directory)

### Agente (PowerShell como administrador, em cada DC)

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.1-1.msi -OutFile $env:TEMP\wazuh-agent.msi
msiexec.exe /i $env:TEMP\wazuh-agent.msi /q WAZUH_MANAGER="10.0.0.50" WAZUH_AGENT_GROUP="windows-dc"
Start-Service WazuhSvc
```

Troque `4.14.1` pela versão do seu servidor. O `msiexec /q` não mostra nada na tela; confira no painel do Wazuh se o agente aparece como **Active**.

> **Erro 1618 / "Failed to grab execution mutex":** outro instalador MSI está rodando (atualizador de algum programa, por exemplo). Veja os processos `msiexec`, encerre o que estiver travado e instale de novo.

### Auditoria

Sem auditoria, o Windows não registra os eventos, e o Wazuh não tem o que detectar. Confira o estado atual:

```powershell
auditpol /get /category:*
```

Os padrões do Windows Server já cobrem boa parte. Ligue o que faltar, por exemplo:

```powershell
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
```

| Subcategoria | Por quê |
|---|---|
| Credential Validation / Kerberos Authentication Service | Força bruta e senha errada (4776, 4771) |
| User Account Management / Security Group Management | Conta criada, membro em grupo privilegiado (4720, 4728, 4732) |
| Logon / Account Lockout | Logons e bloqueios (4624, 4625, 4740) |
| Audit Policy Change | Alguém desligando a auditoria (4719) |

> **Cuidado com GPO:** se você configurar **qualquer** item de *Advanced Audit Policy Configuration* numa GPO, o Windows passa a usar **só** o que está na GPO e zera o resto. Ou a GPO inclui tudo o que está ligado hoje, ou use `auditpol` local como acima.

Aumente também o log de Segurança. Com o padrão de 20 MB, ele é sobrescrito em poucas horas num DC:

```powershell
wevtutil sl Security /ms:1073741824
```

## 2.2 Servidores Windows (que não são DC)

O procedimento é o mesmo do DC, com `WAZUH_AGENT_GROUP="windows-server"`. Num Terminal Server, a instalação é **uma vez por máquina**, como serviço, e não por usuário.

## 2.3 Servidores Linux

Ubuntu/Debian:

```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update
sudo WAZUH_MANAGER="10.0.0.50" WAZUH_AGENT_GROUP="linux" apt-get install -y wazuh-agent
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Depois, segure a versão do agente, para que um `apt upgrade` não o deixe mais novo que o servidor:

```bash
sudo apt-mark hold wazuh-agent
```

## 2.4 Proxmox VE

Os nós são Debian, então a instalação é a mesma do Linux, com `WAZUH_AGENT_GROUP="proxmox"`. O `agent.conf` do grupo (`wazuh/shared/proxmox/agent.conf`) já resolve as particularidades de hipervisor:

- O Proxmox loga no **journald** (não há `/var/log/syslog`). O agente lê o journald filtrado **só** pelos programas que interessam: `sshd`, `sudo`, `pvedaemon`, `pveproxy`, `qm`, `pct`, `vzdump`, `useradd` etc.
- Lê o `/var/log/pveproxy/access.log` para ver as chamadas da API e da tela web (alteração de usuários, permissões, 2FA).
- A integridade de arquivos **não** olha discos de VM, backups, ISOs nem o estado de cluster, que mudam o tempo todo. Ela vigia contas, sudo, SSH e os arquivos de usuários e permissões do Proxmox.
- As verificações pesadas rodam de madrugada.

## 2.5 Firewall SonicWall (SonicOS 7)

1. **Device → Log → Syslog → Syslog Servers → Add:** IP do Wazuh, porta 514, formato **Default**.
2. Instale o decoder do kit e ative o `decoder_exclude` (ver [instalação](01-instalacao.md)).
3. **Subir a prioridade dos eventos que interessam.** O syslog só envia eventos com prioridade igual ou acima do *Logging Level* (normalmente *Warning*). Muitos eventos úteis vêm como *Inform*. Em **Device → Log → Settings**, filtre pelo ID de cada evento e mude a prioridade **dele** para *Warning*:

| ID | Evento | Regra |
|---|---|---|
| 29 | Login de administrador | 100410 |
| 199, 235 | Login de admin pela CLI / VPN | 100413 |
| 236 | Login de admin **pela WAN** | 100414 |
| 238 | Login de usuário pela WAN | 100420 |
| 246, 1585 | Login negado | 100430 / 100431 |
| 1382, 1432 | Configuração alterada | 100440-100445 |
| 1383 | Alteração de configuração falhou | 100446 |

Os eventos 33, 237 e 1080 (VPN) costumam já vir como *Alert*.

> **Atenção:** mude a prioridade **evento por evento**. O botão *Edit* da **categoria** aplica as opções (incluindo e-mail e IPFIX) a todos os eventos dela de uma vez.

4. No `<remote>` do `ossec.conf`, coloque **só** o IP do firewall em `allowed-ips`.

## 2.6 Conferir

- **Agents:** cada máquina aparece como **Active**, e no grupo certo.
- **Threat Hunting:** filtre por `rule.groups: soc` para ver só as detecções do kit.
- Faça um teste controlado para cada fonte: uma senha errada no AD, um login no firewall, um login SSH num nó do Proxmox. Veja se o alerta chega.
