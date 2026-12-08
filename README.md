# 🛡️ Wazuh SOC Kit

**Um SOC interno para pequenas e médias empresas, com ferramentas open source.**
Regras, decoders, configurações e um serviço em Python que transformam o [Wazuh](https://wazuh.com) numa central de monitoramento que avisa a equipe no Telegram, com contexto.

> *An internal SOC kit for small/medium businesses built on Wazuh: custom detection rules (Active Directory, SonicWall, Proxmox, Linux), a SonicWall decoder, Telegram alerting and a Python service for alert triage, email-account auditing and look-alike domain monitoring.*

Este kit nasceu de uma implantação real em produção: controladores de domínio, cluster Proxmox, servidores Windows e Linux e firewall SonicWall. Tudo aqui é genérico. Troque os valores marcados com `TROCAR` e os exemplos (`10.0.0.x`, `example.com.br`) pelos do seu ambiente.

---

## Arquitetura

```
 Controladores AD ──agente──┐
 Servidores Windows ─agente─┤                                         ┌─ Notificação (Telegram / Teams / e-mail)
 Servidores Linux ──agente──┤                                         ├─ Painel de alertas com status
 Nós Proxmox ───────agente──┼──▶  WAZUH  ──alerta nível ≥ 10──▶ CENTRAL ┼─ Triagem com IA (opcional)
 Firewall SonicWall ─syslog─┘  (detecção,                             └─ Histórico (SQLite)
                               retenção)
                                  ▲
       Módulos da Central ────────┘  (eventos JSON)
       • Auditor das caixas de e-mail do cPanel (de hora em hora)
       • Monitor de domínios parecidos / typosquatting (diário)
```

## O que ele detecta

| Fonte | Exemplos de detecção |
|---|---|
| **Active Directory** | Membro adicionado a grupo privilegiado, conta criada/reabilitada, **log de segurança apagado**, política de auditoria alterada, conta bloqueada |
| **Firewall SonicWall** | Login de admin (pela LAN, VPN, CLI ou **pela internet**), **alteração de configuração** com quem/de onde/o quê, alteração fora do horário ou no fim de semana, **força bruta na VPN**, VPN de madrugada, máquina insistindo em sites de malware/phishing |
| **Proxmox VE** | Login vindo de fora da rede interna, **VM apagada**, **backup com erro**, alteração de usuário/permissão/2FA |
| **Linux** | Login com sucesso de um IP que fazia força bruta, usuário com UID 0, sudo baixando/executando algo suspeito, chave SSH nova |
| **E-mail (cPanel)** | **Encaminhamento para fora da empresa**, filtro que esconde e-mails de boleto/pagamento (fraude BEC), conta nova, respondente automático novo |
| **Domínios** | Domínio parecido com o da empresa registrado (variações de digitação, homóglifos, `empresa-financeiro.com`) e certificados emitidos com o nome da marca |

Todas as regras têm mapeamento **MITRE ATT&CK**. A lista completa, com os playbooks de resposta, está em [docs/03-deteccoes-e-playbooks.md](docs/03-deteccoes-e-playbooks.md).

## Alerta no Telegram

```
🟠 ALTO · nível 12

SOC SonicWall: força bruta na VPN/firewall: 8+ logins negados de 203.0.113.9 em 5 min

📡 Fonte: Firewall (log recebido pelo SOC)
🌐 Origem: 203.0.113.9
👤 Usuário: admin
🕒 Quando: 08/12 14:39:28
🎯 Técnica: T1110 Brute Force

 id=firewall sn=... m=1585 msg="User login denied" ...
Alerta #42 · regra 100431 · Wazuh: https://10.0.0.50
```

Tudo o que vem do log é escapado antes de ir para o HTML do Telegram. Se o Telegram recusar a formatação, a mensagem é reenviada em texto puro, porque **formatação nunca pode impedir um alerta de sair**.

## O diferencial: calibragem

Wazuh recém-instalado gera ruído. No primeiro dia deste projeto, eram **mais de 900 alertas por minuto**, quase todos bloqueios rotineiros do filtro de conteúdo do firewall. O kit traz o que foi aprendido para chegar a poucos alertas por hora, todos acionáveis:

- **Decoder próprio do SonicWall**, que substitui o nativo. O nativo perde o IP de origem nos logins de admin e não extrai usuário, site e categoria.
- **Rotina fica em nível 0**, mas o sinal dentro da rotina sobe. Exemplo: bloqueio de site é ruído, mas 5 bloqueios de *malware/phishing* da mesma máquina em 10 minutos viram alerta.
- **Exceções estreitas:** quando a TI aceita um ruído conhecido, a exceção amarra *conta + origem + código de erro*, nunca a regra inteira.
- **Coleta seletiva:** journald filtrado por programa nos hipervisores e integridade de arquivos fora dos discos de VM.
- **Retenção definida desde o início:** 90 dias pesquisáveis e 1 ano em arquivo compactado.

Detalhes em [docs/04-calibracao.md](docs/04-calibracao.md).

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `wazuh/rules/soc_rules.xml` | Regras de detecção (Linux, AD, SonicWall, Proxmox, módulos) |
| `wazuh/decoders/soc_decoders.xml` | Decoder do SonicWall (substitui o nativo) |
| `wazuh/shared/<grupo>/agent.conf` | Configuração centralizada por grupo de agentes: `windows-dc`, `windows-server`, `linux`, `proxmox` |
| `wazuh/integrations/custom-central-soc` | Script que envia os alertas do Wazuh para a Central |
| `wazuh/ossec.conf-trechos.xml` | Trechos para o `ossec.conf` (syslog, integração, eventos dos módulos, decoder) |
| `central/` | Serviço da Central (FastAPI): API, painel, notificações, triagem com IA |
| `central/modules/` | `email_audit.py` (cPanel) e `domain_monitor.py` (typosquatting) |
| `deploy/` | Serviços e timers do systemd, política de retenção |
| `docs/` | Instalação, fontes de log, detecções/playbooks e calibragem |
| `tests/` | Testes offline: `python tests/test_central.py` |

## Como usar

1. [Instalação](docs/01-instalacao.md): VM, Wazuh, regras e Central
2. [Fontes de log](docs/02-fontes-de-log.md): AD, servidores, Proxmox e SonicWall
3. [Detecções e playbooks](docs/03-deteccoes-e-playbooks.md): o que cada alerta significa e o que fazer
4. [Calibragem](docs/04-calibracao.md): como tirar o ruído sem perder o sinal

## Segurança da própria Central

- A Central guarda os logs da empresa inteira. **Não exponha a VM na internet.** Libere as portas só para a rede interna.
- Credenciais ficam só no `.env` (permissão 600), que o `.gitignore` já exclui.
- O painel exige login, a API exige token, e o conteúdo dos alertas é escapado contra XSS.
- O token do cPanel é usado só em funções de leitura (`list_*`).
- A triagem com IA (`CENTRAL_AI=1`) envia o conteúdo do alerta para uma API externa. Avalie com o responsável pela LGPD antes de ligar.

## Stack

Wazuh 4.14 · Python 3.12 · FastAPI · SQLite · systemd · Telegram Bot API · Ubuntu Server 24.04 · Proxmox VE

## Licença

[MIT](LICENSE)
