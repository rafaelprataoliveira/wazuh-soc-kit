# 3. Detecções e playbooks

## 3.1 Regras do kit

Nível ≥ 10 vai para a Central e é notificado. Abaixo disso, fica registrado no Wazuh para investigação.

| Regra | Nível | O que detecta | Fonte | Playbook |
|---|---|---|---|---|
| 100100 | 14 | Login com sucesso de um IP que fazia força bruta | Linux (e qualquer fonte com `authentication_success`) | A |
| 100102 | 15 | Usuário Linux com UID 0 (backdoor) | Linux | A |
| 100101 | 10 | Novo usuário Linux | Linux | A |
| 100103 | 12 | sudo com download, `/tmp` ou shell suspeito | Linux | A |
| 100104 | 12 | Chave SSH adicionada em `authorized_keys` | Linux / Proxmox | A |
| 100200 | 13 | Membro adicionado a grupo privilegiado | AD | B |
| 100201 | 10 | Conta do AD criada ou reabilitada | AD | B |
| 100202 | 15 | Log de segurança do Windows apagado | Windows | C |
| 100203 | 12 | Política de auditoria alterada | Windows | C |
| 100204 | 10 | Conta bloqueada por senha errada | AD | acompanhar |
| 100401 | 9 | Acesso bloqueado a site de malware/phishing | SonicWall | — |
| 100402 | 12 | Mesma máquina insistindo em sites perigosos (5 em 10 min) | SonicWall | F |
| 100410 | 3 | Login de administrador no firewall | SonicWall | — |
| 100413 | 11 | Login de admin pela VPN ou CLI | SonicWall | G |
| 100414 | 13 | Login de admin **pela internet (WAN)** | SonicWall | G |
| 100420 / 100422 | 4 / 9 | Login na VPN / login na VPN de madrugada | SonicWall | — |
| 100430 / 100431 | 5 / 12 | Login negado / força bruta (8 em 5 min) | SonicWall | G |
| 100440 | 8 | Configuração do firewall alterada | SonicWall | — |
| 100442 | 12 | Configuração alterada de fora da rede interna | SonicWall | G |
| 100443 | 10 | Alteração sensível (usuários, regras, NAT, VPN, segurança) | SonicWall | G |
| 100444 / 100445 | 10 | Alteração fora do horário / no fim de semana | SonicWall | G |
| 100500 | 12 | Login no Proxmox vindo de fora da rede interna | Proxmox | A |
| 100501 | 10 | VM ou container apagado | Proxmox | H |
| 100502 | 10 | Backup com erro | Proxmox | H |
| 100503 | 10 | Alteração de usuário/permissão/2FA no Proxmox | Proxmox | B |
| 100301 | 12 | Encaminhamento de e-mail para fora da empresa | Módulo e-mail | D |
| 100302 | 12 | Filtro que esconde ou apaga e-mails de pagamento | Módulo e-mail | D |
| 100303 | 10 | Conta de e-mail nova / respondente automático novo | Módulo e-mail | D |
| 100310 | 11 | Domínio parecido com o da empresa | Módulo domínios | E |
| 100390 | 7 | Um módulo da Central falhou | Central | corrigir |

As regras nativas do Wazuh de nível ≥ 10 também chegam na Central, por exemplo: força bruta SSH (5712, 5763), muitas falhas de logon no Windows (60204, 60205) e malware.

## 3.2 Playbooks

### A. Possível invasão em servidor Linux / hipervisor

1. **Conter:** bloqueie o IP de origem no firewall. Se o login for confirmado como não autorizado, **isole a máquina da rede sem desligar**, para preservar a memória.
2. **Confirmar:** rode `last -i`, `who`, `ps auxf`, `ss -tupan`, os crontabs de todos os usuários, `ls -la /tmp /dev/shm` e `awk -F: '$3==0' /etc/passwd`.
3. **Erradicar:** remova usuários e chaves SSH desconhecidos, troque as senhas e revise o sudoers e os crons.
4. **Corrigir a causa:** SSH só com chave, sem login de root, e a porta 22 aberta só para a rede da TI ou para a VPN.

### B. Conta privilegiada nova (AD / Proxmox)

1. Confirme com quem fez a mudança (`subjectUserName`) se ela foi planejada.
2. **Se não foi:** remova a conta do grupo, desabilite a conta criada e troque a senha de quem fez. Trate como invasão: revise os logins dessa conta nas últimas 24h.
3. Se foi planejada, marque o alerta como "Falso positivo" e anote o chamado.

### C. Log apagado ou auditoria desligada

**É incidente até prova em contrário.** É o que invasores fazem para apagar rastros. Identifique quem fez. Se não houver explicação, desabilite a conta, isole a máquina e revise tudo o que a conta fez nas últimas 48h.

### D. Conta de e-mail possivelmente invadida (fraude de boleto / BEC)

1. **Remova o encaminhamento ou o filtro.** Anote o destino antes, porque é evidência.
2. **Troque a senha** e encerre as sessões no webmail.
3. Revise os itens enviados e a lixeira das últimas 2 semanas.
4. **Se saiu algum e-mail falso:** avise o financeiro, os clientes e os fornecedores **por telefone**.

### E. Domínio parecido

Use `whois`, veja a data de criação e consulte o MX, **sem abrir o site**. Se o domínio for recente e tiver e-mail, bloqueie o domínio no filtro de e-mail, avise o financeiro e os compradores e peça a derrubada ao registrador.

### F. Máquina insistindo em sites perigosos

1. Identifique a máquina pelo IP (DHCP/ARP) e o usuário que está nela.
2. Rode uma varredura completa do antivírus. Veja programas e extensões de navegador instalados recentemente.
3. Se for celular na rede Wi-Fi interna, mova o aparelho para a rede de visitantes.

### G. Acesso administrativo suspeito no firewall

1. Confirme com o dono do usuário: foi ele, a essa hora, desse IP?
2. **Se não foi:** troque a senha da conta, encerre as sessões de administração e revise o que foi alterado (eventos 1382/1432 do mesmo usuário).
3. Admin pela WAN (100414): desative a administração pela WAN. Ela só deveria funcionar pela LAN ou pela VPN.
4. Força bruta (100431): bloqueie o IP de origem e confira se a conta alvo existe.

### H. VM apagada ou backup com erro

- **VM apagada:** confirme quem foi e se a remoção foi planejada (veja o usuário no `full_log`). Se não foi, restaure do backup e trate como incidente.
- **Backup com erro:** verifique o espaço no storage de backup e rode o job manualmente. Backup quebrado é o que transforma um ransomware em desastre.
