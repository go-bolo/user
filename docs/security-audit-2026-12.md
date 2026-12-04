# Relatório de análise de segurança

**Projeto:** `github.com/go-bolo/user`  
**Data:** 2026-12-04  
**Tipo:** revisão estática de código-fonte  
**Escopo:** autenticação, autorização, gerenciamento de usuários, sessões, recuperação de senha e emissão/validação de tokens nos arquivos deste módulo.

## Resumo executivo

Foi confirmada por teste de handler uma falha de autorização que permite a usuários autorizados a atualizar o próprio perfil atribuir roles arbitrárias, incluindo uma role administrativa. Uma sessão com apenas `update_user` alterou a própria role para `administrator` via endpoint genérico, sem possuir `manage_users`. A rota específica de ACL exige `manage_users`, mas essa proteção é contornada pelo CRUD genérico.

Também foram identificados riscos importantes na configuração padrão de cookies, ausência de proteção contra tentativas repetidas de login e política mínima de senha fraca. Há ainda exposição de tokens de redefinição em logs e possibilidade de redirecionamento externo após uma redefinição válida.

SEC-01 a SEC-07 foram exercitadas por testes de reprodução usando o router/handlers do plugin, SQLite em memória e Redis de teste quando necessário. Os testes reproduzem comportamentos do módulo em condições controladas, não testam uma aplicação em produção nem garantem que nenhuma camada externa aplique controles adicionais. Alguns impactos dependem das roles/permissões configuradas pela aplicação consumidora.

## Achados

### SEC-01 — Escalada de privilégio por atribuição de roles no endpoint de atualização

**Severidade: Crítica**  
**CWE:** CWE-862 (Missing Authorization), CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)

**Evidência:** `Controller.go:208-256` verifica `ctx.Can("update_user")` e então faz bind do corpo diretamente sobre o modelo carregado (`c.Bind(&body)`), salvando o registro. `models/UserModel.go:41` expõe `Roles` como campo JSON e `UserModel.Save` (`models/UserModel.go:224-226`) serializa a lista recebida para a coluna persistida de roles. Em contraste, `Controller.go:429-450` protege a rota de alteração de roles com a permissão mais restrita `manage_users`.

**Impacto:** um usuário autenticado que possa atualizar o próprio perfil pode enviar `roles` com uma role privilegiada e obter as permissões associadas nas requisições seguintes. O mesmo risco existe em qualquer atualização de usuário alcançável por um ator que tenha `update_user`. As roles emitidas em JWT também podem perpetuar a elevação até a expiração do token (`oauth2_jwt/jwt.go:42-54`). A explorabilidade prática depende de quais atores recebem `update_user` na configuração do app; a rota deve ser considerada vulnerável enquanto o campo não for explicitamente excluído da atualização comum.

**Validação dinâmica:** confirmada por `TestSecurityReproduction_UserCanAssignOwnAdminRoleThroughGenericUpdate`, em `AuthController_test.go`. O teste autentica um usuário cuja role `owner` possui apenas `update_user`, envia `PATCH /api/user/9012001` com `roles: ["administrator"]` e verifica `200 OK` mais a role privilegiada persistida no banco SQLite. O usuário não tem `manage_users`. Isso reproduz o caminho HTTP do handler, não uma instância de produção.

**Recomendação:** separar DTOs de leitura/escrita e não aceitar `roles` no endpoint genérico; permitir alteração de roles exclusivamente por operação administrativa com autorização explícita e verificada no servidor. Adicionar testes de regressão provando que update próprio, create e demais rotas genéricas não alteram roles e que o endpoint ACL retorna 401/403 sem autorização.

### SEC-02 — Cookie de sessão sem HttpOnly por padrão

**Severidade: Alta**  
**CWE:** CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)

**Evidência:** `helpers/session_helpers.go:11-14` define `HttpOnly` usando `SITE_SESSION_HTTP_ONLY`, cujo default é `false`. As sessões são instaladas globalmente em `AuthPlugin.go:90-100`.

**Impacto:** JavaScript executado na origem da aplicação, por exemplo após uma vulnerabilidade XSS, pode ler o cookie de sessão e facilitar o sequestro da conta. A ausência de HttpOnly não cria XSS por si só, mas aumenta significativamente seu impacto.

**Recomendação:** usar `HttpOnly: true` como padrão não sobrescrevível em produção. Revisar também `Secure`, `SameSite` e escopo `Path` do cookie; o código deste helper não define `SameSite` nem `Secure` explicitamente. Confirmar o comportamento efetivo da store e configurar os atributos de forma explícita.

### SEC-03 — Proteção contra força bruta não integrada aos fluxos de login

**Severidade: Alta**  
**CWE:** CWE-307 (Improper Restriction of Excessive Authentication Attempts)

**Evidência:** `SessionController.go:62-80` valida credenciais sem chamar throttling. `oauth2_password/handlers.go:32-45` faz o mesmo no fluxo OAuth2. A implementação reutilizável existe em `security/loginThrottle.go`, mas a própria especificação de autenticação (`docs/authentication/spec.md:204-212`) registra que ela não é integrada a handlers.

**Impacto:** tentativas automatizadas podem testar senhas contra contas sem bloqueio/limitação efetiva por conta ou origem neste módulo. Controles externos podem reduzir o risco, mas não são aplicados nem garantidos pelo código analisado.

**Recomendação:** integrar limitação nos endpoints de sessão e OAuth2, cobrindo falhas e sucessos; aplicar limites por conta e por IP com armazenamento confiável, respostas não enumeráveis e monitoramento. Testar bloqueio e recuperação do contador no nível de handler.

### SEC-04 — Senhas de apenas três caracteres são aceitas

**Severidade: Alta**  
**CWE:** CWE-521 (Weak Password Requirements)

**Evidência:** `AuthController.go:53-66` e `AuthController.go:799-804` usam `validate:"required,min=3"` para definição/alteração e redefinição de senha. `oauth2_password/handlers.go:15-18` não acrescenta política de senha, pois autentica credenciais já definidas.

**Impacto:** senhas extremamente curtas podem ser adivinhadas com facilidade, agravado pela falta de throttling identificada em SEC-03.

**Recomendação:** elevar o mínimo conforme política da aplicação (por exemplo, 12 caracteres para senha de uso geral), permitir frases-senha e senhas longas, bloquear senhas comuns/comprometidas e não exigir regras arbitrárias de composição. Planejar compatibilidade para contas já existentes sem reduzir os controles novos.

### SEC-05 — Token de redefinição pode ser gravado em logs

**Severidade: Alta**  
**CWE:** CWE-532 (Insertion of Sensitive Information into Log File)

**Evidência:** quando o envio do e-mail falha, `AuthController.go:639-653` registra `resetTokenURL`, que contém token de redefinição utilizável. Respostas de erro também interpolam o token em mensagens internas nos caminhos de validação (`AuthController.go:753-756` e `846-851`); a exposição dependerá do tratamento e logging de erros do host.

**Impacto:** qualquer pessoa com acesso aos logs, agregadores, backups ou alertas que contenham essas URLs pode tomar posse da conta antes do consumo/expiração do token.

**Recomendação:** nunca registrar token, URL completa de reset, senha ou credencial. Substituir o log por identificador de usuário, resultado do envio e ID de correlação. Revisar retenção e acesso aos logs já produzidos e invalidar tokens potencialmente expostos.

### SEC-06 — Redirecionamento externo após redefinição de senha

**Severidade: Média**  
**CWE:** CWE-601 (URL Redirection to Untrusted Site / Open Redirect)

**Evidência:** `AuthController.go:799-804` aceita `redirectOnSucess` do cliente. Após validar e consumir um token válido, `AuthController.go:881-883` redireciona diretamente para esse valor sem validar origem ou esquema.

**Impacto:** um atacante pode convencer a vítima a concluir uma redefinição legítima e, em seguida, levá-la a um domínio controlado pelo atacante. O endpoint requer um token válido, portanto a falha não concede por si só acesso à conta, mas facilita phishing e abuso de confiança na origem.

**Recomendação:** remover redirecionamentos arbitrários ou aceitar apenas caminhos relativos locais/URLs allowlisted; rejeitar esquemas e hosts externos. Adicionar testes para `https://attacker.example`, URLs protocol-relative (`//host`) e esquemas não HTTP.

### SEC-07 — Endpoint de metadados ACL é público

**Severidade: Baixa**  
**CWE:** CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)

**Evidência:** `UserPlugin.go:45-47` registra `GET /acl/permission`; `Controller.go:414-419` retorna a lista global de roles sem verificar autenticação ou permissão.

**Impacto:** visitantes anônimos podem enumerar nomes de roles e permissões configurados no host, informação útil para reconhecimento e preparação de ataques. Não atribui roles nem concede autorização por si só.

**Recomendação:** se essa enumeração não for deliberadamente pública, exigir autenticação e permissão apropriada. Retornar somente os metadados estritamente necessários ao cliente.

## Validação por testes

- `go test ./... -run '^TestSecurityReproduction_' -count=1` — passou para todas as reproduções SEC-01 a SEC-07. Nestes testes, passar significa que os comportamentos vulneráveis descritos abaixo foram observados.
- SEC-01 (`AuthController_test.go`): `PATCH` autenticado atribuiu e persistiu `administrator` a um usuário sem `manage_users`, mas com `update_user`.
- SEC-02 (`SecurityFindings_test.go`): `GetSessionOptions` produziu `HttpOnly=false` com configuração não definida/vazia.
- SEC-03: cinco tentativas consecutivas com senha errada para uma conta existente foram todas processadas como falha comum (`400`); nenhuma foi limitada ou bloqueada pelo fluxo OAuth2 testado.
- SEC-04: a troca de senha via endpoint autenticado aceitou `abc` e o hash foi validado contra essa senha depois da gravação.
- SEC-05: sem plugin de e-mail disponível, a requisição de recuperação gerou token e o token utilizável apareceu no output de log capturado.
- SEC-06: após apresentar token de recuperação válido, o endpoint respondeu `302` com `Location: https://attacker.example/landing`.
- SEC-07: uma requisição anônima a `GET /acl/permission` recebeu `200` e dados de roles.
- `go test ./...` — todos os pacotes passaram com os testes de reprodução incluídos. Isso não significa que os achados estejam corrigidos; os testes atuais documentam e confirmam os comportamentos vulneráveis.
- Os testes são intencionalmente provas das falhas. Após cada correção, substitua as asserções de reprodução por testes de regressão que exijam bloqueio/rejeição e comprovem que dados sensíveis ou privilégios não foram alterados/expostos.

## Controles positivos observados

- `POST /acl/user/:userID/roles` verifica autenticação e `manage_users` antes de persistir roles (`Controller.go:429-450`). Esse controle não protege SEC-01 porque o endpoint genérico aceita a mesma propriedade.
- O plugin JWT fixa o algoritmo HS256, exige secret configurado e valida issuer, audience, subject e expiração (`oauth2_jwt/jwt.go`, `oauth2_jwt/config.go`).
- A redefinição de senha consome o registro do token após alteração (`AuthController.go:854-861`), oferecendo uso único no fluxo implementado.
- O fluxo OAuth2 bloqueia contas inativas ou bloqueadas antes de emitir tokens (`oauth2_password/handlers.go:79-97`).

## Prioridade recomendada

1. Corrigir SEC-01 imediatamente e auditar as roles existentes em busca de contas que tenham obtido privilégios indevidos.
2. Invalidar sessões e tokens de contas suspeitas e revisar logs para exposição de tokens de redefinição (SEC-05).
3. Corrigir os padrões de cookie e integrar limitação de tentativas de login (SEC-02 e SEC-03).
4. Fortalecer política de senha e restringir redirecionamentos pós-reset (SEC-04 e SEC-06).
5. Decidir explicitamente se a enumeração de ACL é uma funcionalidade pública (SEC-07).

## Limitações

- A revisão cobre este repositório/módulo, não aplicações consumidoras, configuração de roles, proxy/WAF, políticas Redis/DB, TLS, DNS, infraestrutura de e-mail ou cabeçalhos globais.
- A execução dinâmica foi limitada aos handlers/helpers reproduzidos nos testes, com dependências locais de teste; não representa a aplicação consumidora em produção e não inspeciona proxy/WAF ou controles externos. Não houve verificação das dependências contra advisories/CVEs.
- Algumas condições dependem da configuração do host, especialmente quem possui `update_user`, os caminhos de middleware e a política operacional de logs.
- O diretório de trabalho fornecido não contém metadados Git no nível analisado; o relatório registra o estado inspecionado, não um commit/hash de referência.
