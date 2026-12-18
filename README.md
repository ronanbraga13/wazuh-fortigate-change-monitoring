# Monitoramento de alterações no FortiGate com Wazuh

🚧 **LAB em construção** — última atualização: 18/12/2026.

## Objetivo

Implementar um SIEM com Wazuh para receber, decodificar e correlacionar logs do FortiGate, com foco na auditoria de alterações administrativas, autenticações e notificações de segurança. O ambiente é exclusivamente de laboratório.

## Infraestrutura

| Componente | Configuração |
|---|---|
| Virtualização | PNETLab |
| Servidor | Ubuntu Server 22.04 LTS |
| Recursos | 4 vCPU, 8 GB de RAM e disco de aproximadamente 97 GB |
| SIEM | Wazuh 4.14.11 (All-in-One) |
| Serviços compartilhados | Wazuh Manager, Indexer, Dashboard, Filebeat e Oxidized |
| Firewall integrado | FW_MATRIZ |
| Comunicação | Syslog UDP/514 na VLAN de monitoramento |

O servidor de backup existente foi reaproveitado para evitar a criação de novas máquinas virtuais e reduzir o consumo de recursos do laboratório.

```mermaid
flowchart LR
    F[FortiGate Matriz] -->|Syslog UDP/514| M[Wazuh Manager]
    M -->|Alertas| B[Filebeat]
    B --> I[Wazuh Indexer]
    I --> D[Wazuh Dashboard]
    O[Oxidized] --- H[Servidor Ubuntu compartilhado]
    M --- H
```

## 1. Instalação e validação

A instalação All-in-One foi concluída em 07/12/2026. Os serviços do Wazuh e do Oxidized ficaram ativos simultaneamente, sem conflito de portas.

| Serviço | Porta TCP |
|---|---:|
| Dashboard | 443 |
| Oxidized | 8888 |
| Comunicação de agentes | 1514 |
| Registro de agentes | 1515 |
| Indexer REST (loopback) | 9200 |
| Indexer transport (loopback) | 9300 |
| API do Wazuh | 55000 |

## 2. Troubleshooting na inicialização

Na retomada do laboratório, em 17/12/2026, os serviços Manager e Indexer apresentaram falha de inicialização por timeout do systemd.

| Serviço | Limite observado | Ajuste realizado |
|---|---:|---:|
| Wazuh Indexer | 180 s | 600 s |
| Wazuh Manager | 45 s | 300 s |

Foram utilizados overrides do systemd, preservando os arquivos originais. Após a inicialização individual, todos os serviços retornaram ao estado `active`, e o Dashboard voltou a ficar acessível. A causa subjacente da lentidão ainda não foi determinada; o teste de persistência após novo reboot permanece pendente.

## 3. Integração FortiGate → Wazuh

No Ubuntu, foi realizado backup de `/var/ossec/etc/ossec.conf` e adicionado um bloco de recebimento Syslog dentro de `<ossec_config>`, fora de `<global>`. O bloco original de comunicação dos agentes foi preservado.

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>10.0.20.1</allowed-ips>
  <local_ip>10.0.20.2</local_ip>
</remote>
```

No FortiGate Matriz, o envio foi direcionado ao coletor na rede de monitoramento, utilizando UDP/514 e o formato padrão.

```bash
/var/ossec/bin/wazuh-remoted -t
systemctl restart wazuh-manager
ss -lunp | grep ':514 '
tcpdump -ni any udp port 514 -A
```

O processo `wazuh-remoted` ficou em escuta e os pacotes chegaram ao servidor. Os logs foram processados pelo decoder nativo `fortigate-firewall-v6`, os alertas foram indexados e a visualização foi confirmada no Dashboard.

## 4. Cenários validados

| Cenário | Resultado |
|---|---|
| Correlação de tráfego ICMP | Alerta nativo 81619, nível 3 |
| Falha de autenticação administrativa | Alerta nativo, nível 4 |
| Autenticação administrativa bem-sucedida | Alerta nativo 81626, nível 3 |
| Logout administrativo | Alerta nativo 81616, nível 4 |
| Alteração geral de configuração | Alerta nativo 81608, nível 7 |
| Criação de objeto de endereço | Alerta nativo 81631, nível 3 |
| Edição de objeto de endereço | Alerta nativo de alteração, visualizado no Dashboard |
| Exclusão de objeto de endereço | Alerta personalizado 100100, nível 7, validado no Logtest e no Dashboard |

Todos os testes foram realizados de forma controlada, utilizando objetos temporários não associados a políticas de firewall.

## 5. Investigação: ausência de alerta de exclusão

O FortiGate transmitiu os eventos de criação e exclusão do objeto de endereço de teste, ambos com o Log ID `0100044547`. O evento de exclusão foi confirmado na captura de pacotes, mas não apareceu em `/var/ossec/logs/alerts/alerts.json`.

A inspeção da regra nativa `81631` mostrou que ela exige a ação `Add`. O teste com `/var/ossec/bin/wazuh-logtest` confirmou, para a exclusão, os seguintes resultados:

```text
Phase 2: Completed decoding.
  name: fortigate-firewall-v6
  action: Delete
  logid: 0100044547

Phase 3: Completed filtering (rules).
  id: 81603
  level: 0
  description: Fortigate messages grouped.
```

O evento foi decodificado corretamente, mas ficou associado à regra de agrupamento de nível 0. Para a amostra testada, a ausência de alerta está relacionada à cobertura da regra nativa, não ao transporte Syslog.

## 6. Regra personalizada de exclusão (18/12/2026)

A regra 100100 foi criada no arquivo `/var/ossec/etc/rules/fortigate_custom_rules.xml`, sem modificar o ruleset nativo. O ID está na faixa recomendada para regras personalizadas. O nível 7 foi definido para este laboratório.

```xml
<group name="fortigate,syslog,configuration_change,">
  <rule id="100100" level="7">
    <if_sid>81603</if_sid>
    <action>Delete</action>
    <field name="logid">^0100044547$</field>
    <description>FortiGate: Exclusão de objeto de configuração.</description>
  </rule>
</group>
```

Arquivo utilizado: [fortigate_custom_rules.xml](regras/fortigate_custom_rules.xml).

### Validação e ajuste

A primeira versão utilizava `<action>^Delete$</action>`. Embora a validação de configuração não apresentasse erros, o Logtest continuava retornando a regra pai 81603 (nível 0). A configuração do diretório de regras personalizadas foi conferida. A troca para a comparação literal `<action>Delete</action>` resolveu o problema no teste, mantendo a condição do Log ID.

```bash
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-logtest
```

Resultado do Logtest após a correção: regra 100100, nível 7, com indicação de que um alerta seria gerado.

Após reiniciar o Manager, o objeto temporário foi recriado e excluído no FortiGate. O novo alerta apareceu no Dashboard às 14:47:21 do dia 18/12/2026; a ação Delete, o objeto, o Log ID e a descrição personalizada foram confirmados. O campo log bruto da evidência pública foi ocultado para preservar os identificadores do equipamento.

Filtro utilizado em Threat Hunting → Events:

```text
rule.id: 100100
```

O teste positivo em evento real está concluído. A validação negativa específica da regra (confirmar que Add e Edit não disparam 100100) ainda precisa ser registrada.

**Ponto de retomada:** monitorar criação, edição e exclusão de políticas de firewall desabilitadas, identificar os campos disponíveis e separar as detecções por operação e criticidade.

## Próximas etapas

- [x] Instalar o Wazuh e validar coexistência com Oxidized.
- [x] Recuperar os serviços após falhas de inicialização.
- [x] Integrar FortiGate Matriz e validar o fluxo até o Dashboard.
- [x] Testar autenticação e mudanças de objetos de endereço.
- [x] Identificar a lacuna de detecção para exclusões.
- [x] Criar e validar regra personalizada de exclusão no Logtest e em evento real.
- [ ] Registrar teste negativo da regra 100100 para Add e Edit.
- [ ] Testar criação, alteração e exclusão de políticas desabilitadas.
- [ ] Testar alterações administrativas críticas e correlação de falhas de autenticação.
- [ ] Configurar notificações por e-mail.
- [ ] Integrar o FortiGate da filial RJ.
- [ ] Validar a inicialização após reboot e documentar resultados finais.

## Evidências selecionadas

| Evidência | Registro |
|---|---|
| Recuperação e validação dos serviços | [Serviços ativos](evidencias/01-servicos-ativos.webp) |
| Coletor UDP/514 em escuta | [Validação Syslog](evidencias/02-coletor-syslog.webp) |
| Primeiro alerta indexado | [Dashboard](evidencias/03-alerta-dashboard.webp) |
| Diagnóstico da lacuna de exclusão | [Regra nativa e logtest](evidencias/04-diagnostico-exclusao.png) |

| Validação da regra personalizada | [Logtest](evidencias/05-regra-delete-logtest.png) |
| Alerta real de exclusão | [Dashboard (log bruto ocultado)](evidencias/06-alerta-delete-dashboard.png) |

## Referências

- [Wazuh — configuração de recebimento remoto](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/remote.html)
- [Wazuh — gerenciamento de alertas](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html)
- [Fortinet — referência CLI Syslog](https://docs.fortinet.com/document/fortigate/7.4.12/cli-reference/141516630/config-log-syslogd-setting)

> A documentação permanece parcial. Nenhuma credencial, número de série ou backup integral de configuração é publicado.
