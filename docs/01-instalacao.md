# 1. Instalação (Wazuh + Central)

Tudo roda numa VM só: o Wazuh (coleta, detecção e painel) e o serviço da Central (notificação, painel de alertas, módulos e triagem com IA).

## 1.1 Criar a VM

| Item | Valor |
|---|---|
| Sistema | **Ubuntu Server 24.04 LTS** |
| CPU / RAM | 4 vCPU / 8 GB (suficiente para ~25 agentes mais o syslog do firewall) |
| Disco | 100 GB ou mais. Os logs do firewall crescem rápido |
| Rede | IP fixo na rede interna (reserva no DHCP ou IP estático), ex.: `10.0.0.50` |

No Proxmox: disco em VirtIO SCSI, QEMU guest agent ligado e a VM incluída no job de backup.

**Não exponha esta VM na internet.** Portas que precisam ficar abertas **só dentro da rede** (ex.: com `ufw`):

| Porta | Para quê | Quem acessa |
|---|---|---|
| 1514/tcp | Agentes enviam eventos | Servidores |
| 1515/tcp | Cadastro de agentes novos | Servidores |
| 514/udp | Syslog | Só o IP do firewall |
| 443/tcp | Painel do Wazuh | Rede da TI |
| 22/tcp | SSH | Rede da TI |

## 1.2 Instalar o Wazuh (all-in-one)

```bash
sudo apt update && sudo apt -y upgrade
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```

Para ver as senhas geradas:

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

Guarde as senhas num cofre de senhas e **apague o `wazuh-install-files.tar`** do servidor. Depois, acesse `https://IP-DA-VM`. O aviso de certificado é esperado, porque o certificado é autoassinado.

## 1.3 Regras, decoder e integração

```bash
sudo install -o root  -g wazuh -m 660 wazuh/rules/soc_rules.xml          /var/ossec/etc/rules/
sudo install -o wazuh -g wazuh -m 660 wazuh/decoders/soc_decoders.xml    /var/ossec/etc/decoders/
sudo install -o root  -g wazuh -m 750 wazuh/integrations/custom-central-soc /var/ossec/integrations/
```

Cole os trechos de `wazuh/ossec.conf-trechos.xml` em `/var/ossec/etc/ossec.conf` e troque os valores marcados com `TROCAR`. Inclua o `decoder_exclude` do SonicWall se for usar o decoder do kit. Depois:

```bash
sudo /var/ossec/bin/wazuh-logtest -v       # cole uma linha de log para ver qual regra dispara
sudo systemctl restart wazuh-manager
```

Linhas para testar a regra 100100 (força bruta seguida de login). Cole as falhas várias vezes e depois o sucesso:

```
Dec  7 09:00:01 srv-erp01 sshd[3001]: Failed password for invalid user admin from 203.0.113.47 port 50001 ssh2
Dec  7 09:02:03 srv-erp01 sshd[3200]: Accepted password for suporte from 203.0.113.47 port 51022 ssh2
```

### Grupos de agentes

Crie os grupos e copie a configuração centralizada de cada um:

```bash
for g in windows-dc windows-server linux proxmox; do
  sudo /var/ossec/bin/agent_groups -a -g $g -q
  sudo install -o wazuh -g wazuh -m 660 wazuh/shared/$g/agent.conf /var/ossec/etc/shared/$g/agent.conf
  sudo /var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/$g/agent.conf
done
```

## 1.4 Retenção (defina no primeiro dia)

- **Índices pesquisáveis no painel: 90 dias.** Crie a política em *Indexer management → Index Management → Policies → Create policy → JSON editor* com o conteúdo de `deploy/retencao/ism-retencao-90d.json`.
- **Arquivos brutos compactados: 1 ano.** Use `sudo cp deploy/retencao/cron-retencao-logs /etc/cron.d/soc-retencao-logs`.

## 1.5 Instalar a Central

```bash
sudo useradd --system --home /opt/central-soc --shell /usr/sbin/nologin central
sudo mkdir -p /opt/central-soc /var/log/central-soc
sudo cp -r central deploy requirements.txt .env.example /opt/central-soc/
cd /opt/central-soc
sudo python3 -m venv .venv && sudo .venv/bin/pip install -r requirements.txt
sudo cp .env.example .env && sudo nano .env
sudo chown -R central:central /opt/central-soc /var/log/central-soc
sudo chmod 600 .env
sudo usermod -aG central wazuh && sudo chmod 750 /var/log/central-soc   # o Wazuh lê os eventos dos módulos
```

Gere o `CENTRAL_TOKEN` com o comando abaixo e use o mesmo valor no `<api_key>` do `ossec.conf`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Ative os serviços:

```bash
sudo cp deploy/*.service deploy/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now central-soc.service central-email.timer central-dominios.timer
```

O painel da Central escuta só em `127.0.0.1:8800`. Para acessar de outra máquina, use um túnel SSH:

```bash
ssh -L 8800:127.0.0.1:8800 usuario@IP-DA-VM
```

## 1.6 Notificação no Telegram

1. No Telegram, fale com o **@BotFather**, use `/newbot` e copie o token.
2. Crie um grupo para a equipe, adicione o bot e mande qualquer mensagem no grupo.
3. Descubra o id do grupo (é um número negativo):
   ```bash
   curl -s "https://api.telegram.org/bot<TOKEN>/getUpdates" | python3 -m json.tool | grep -A2 '"chat"'
   ```
4. No `.env`, preencha `TELEGRAM_BOT_TOKEN` e `TELEGRAM_CHAT_IDS`, e depois rode `sudo systemctl restart central-soc`.

O token nunca vai para o log da Central: os erros de envio são registrados sem a URL.

## 1.7 Credenciais

| Credencial | Onde criar | Variável no `.env` |
|---|---|---|
| Bot do Telegram | @BotFather | `TELEGRAM_BOT_TOKEN` |
| Token do cPanel (só leitura) | cPanel → Security → Manage API Tokens | `CPANEL_TOKEN` |
| API da IA (opcional) | Console do provedor | `ANTHROPIC_API_KEY` + `CENTRAL_AI=1` |

**Nunca** coloque credenciais em código, chat ou print. Elas ficam só no `.env`, com permissão 600.
