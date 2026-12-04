# Plano de remediação de segurança — dezembro de 2026

**Origem:** [Relatório de análise de segurança](security-audit-2026-12.md), de 2026-12-04.  
**Executor previsto:** GPT-6 Luna fast.  
**Escopo:** módulo `github.com/go-bolo/user`; não inclui deploy nem acesso à produção.

## Como executar

- Trabalhe na ordem abaixo, uma etapa por vez. Antes de editar, leia os arquivos citados e preserve os contratos necessários aos consumidores. Faça a menor correção segura; não transforme este plano em uma refatoração geral.
- Os testes `TestSecurityReproduction_*` em `AuthController_test.go` e `SecurityFindings_test.go` **passam quando a vulnerabilidade existe**. Para cada achado, substitua a asserção de reprodução por regressão que exija a proteção; não os apague sem cobertura equivalente. Use os helpers de testes existentes (SQLite em memória, `miniredis`, router HTTP).
- Após cada etapa, execute os testes afetados e depois `go test ./...`. Se falharem, corrija antes de avançar; registre qualquer bloqueio e não declare o achado corrigido. Ao terminar, execute `go test ./... -count=1` e `go test ./... -run '^TestSecurityReproduction_' -count=1` **somente se o prefixo original tiver sido mantido**; o resultado esperado agora deve ser seguro, não a reprodução da falha.
- Não inclua tokens, senhas, URLs de reset nem valores de cookies em logs, fixtures persistidas ou relatórios de execução. Mudanças operacionais listadas ao final exigem acesso e responsável pela aplicação consumidora; não alegue tê-las executado a partir deste módulo.

## 1. SEC-01 — impedir escalada de roles (crítica; primeiro bloqueador)

**Código:** `Controller.go` (`Create`, `Update`, `UpdateUserRoles`), `models/UserModel.go`; testes em `AuthController_test.go`.

- [x] Trocar o bind de `UserModel` em `Create`/`Update` por entrada de escrita com lista explícita de campos editáveis. Aplicar somente os campos autorizados ao modelo já carregado; **nunca** copiar `roles`, `rolesText`, `id`, `active`, `blocked` ou outros campos de privilégio/identidade a partir do CRUD genérico. Não confiar em omissão de tags JSON nem em validação feita pelo cliente. Evitar que um `Save` posterior persista valores privilegiados vindos do corpo. Manter `POST /acl/user/:userID/roles` como caminho exclusivo de alteração de roles e sua checagem de `IsAuthenticated` + `manage_users`.
- [x] Como `TestSecurityReproduction_UserCanAssignOwnAdminRoleThroughGenericUpdate` não está presente nesta árvore, adicionar `TestGenericUserWritesIgnorePrivilegedFields`: o usuário com apenas `update_user` não pode persistir `administrator`; um campo de perfil autorizado ainda deve atualizar. Cobrir `PATCH` próprio e de outro usuário permitido, `POST /api/user`, campos privilegiados em combinações com campos legítimos, e ACL sem autenticação (401), sem permissão (403) e com `manage_users` (sucesso). Para payload privilegiado, ignorar sem alteração persistida.
- **Validação SEC-01:** `go test . -run '^TestGenericUserWritesIgnorePrivilegedFields$' -count=1 -v` — passou. `go test ./... -count=1` — passou em todos os pacotes. O teste HTTP confirmou que `PATCH` próprio/de terceiro e `POST /api/user` aceitam a alteração de perfil, mas não persistem roles, identidade ou estado privilegiado enviados no payload; ACL respondeu 401 sem autenticação, 403 sem `manage_users` e permitiu alteração com a permissão.

## 2. SEC-05 — eliminar vazamento de token em logs (alta)

**Código:** `AuthController.go` (`ForgotPassword_RequestWithIdentifier`, `ForgotPassword_ResetPage`, `ForgotPassword_Process`, `SendRequestResetPasswordEmail`); teste em `SecurityFindings_test.go`.

- [x] Remover `resetTokenURL` do log de falha de envio e a concatenação de token em `HTTPError.Internal`. Os logs de criação/envio não registram mais os erros crus do provedor, que podem conter a URL/token; erros devolvidos pela criação do e-mail são genéricos. A entrega autorizada do token por e-mail foi preservada.
- [x] Adicionar regressões para token inválido nos fluxos de página e API, verificando erro interno sem token; capturar os logs quando o envio está indisponível e confirmar ausência do token/URL; confirmar que token válido altera a senha e é consumido. A árvore não contém `SecurityFindings_test.go` nem os testes de reprodução citados pelo plano.
- **Validação SEC-05:** `go test . -run '^TestForgotPassword(InvalidTokenDoesNotLeak|EmailUnavailableDoesNotLogResetToken|ValidTokenResetsPassword)$' -count=1 -v` — passou nos três testes. `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-05:** a captura automatizada cobre a indisponibilidade por ausência de plugin de e-mail, não um servidor SMTP/provedor externo real; erros do provedor não são registrados crus pelo código deste módulo. A auditoria histórica permanece inalterada.

## 3. SEC-02 — cookie de sessão seguro (alta)

**Código:** `helpers/session_helpers.go`, `session.go`, `auth_session.go`; testes de helper e HTTP em `SecurityFindings_test.go`.

- [x] Definir `HttpOnly=true` não sobrescrevível, `SameSite=Lax` e `Secure=true` em produção no objeto central aplicado por todos os salvamentos. A detecção segue `GO_ENV`, usada também pelo `bolo.RequestContext.ENV`. A store `redisstore/v9` é compatível com `gorilla/sessions` e serializa esses atributos nas respostas. `/` permanece o path padrão porque os fluxos usam `/login`, `/logout`, `/auth/*` e `/api/v2/auth/*`; `SITE_SESSION_PATH` continua disponível sem ampliar o padrão.
- [x] Testar login, GET autenticado com re-save, logout e cookie obsoleto expirado em produção com `SITE_SESSION_HTTP_ONLY=false`; todos emitiram `HttpOnly`, `Secure`, `SameSite=Lax` e `Path=/`, incluindo expiração. Testar login em desenvolvimento HTTP: `HttpOnly` e `SameSite=Lax` permanecem e `Secure` fica desativado para manter HTTP local funcional. O teste original `GetSessionOptions` citado em `SecurityFindings_test.go` não existe nesta árvore; cobertura equivalente adicionada em `AuthController_test.go`.
- **Validação SEC-02:** `go test . -run '^TestSessionCookie(SecurityAcrossLifecycle|RemainsUsableOverDevelopmentHTTP)$' -count=1` — passou. `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-02:** clientes consumidores que dependam de cookie cross-site com `SameSite=None` precisam de decisão explícita do host e teste de integração; não foi observada nem presumida essa necessidade nesta biblioteca.

## 4. SEC-03 — limitar tentativas em ambos os logins (alta)

**Código:** `security/loginThrottle.go`, `SessionController.go`, `oauth2_password/handlers.go`, `oauth2_jwt/handlers.go`; testes em `security/loginThrottle_test.go`, `oauth2_jwt/plugin_test.go` e `SecurityFindings_test.go`.

- [x] Antes de verificar a senha, `BeginLogin` reserva atomicamente slots por conta canônica e IP em sorted sets Redis. `MaxErrors` limita falhas confirmadas mais verificações em andamento. Capacidade cheia sem bloqueio confirmado retorna retry de um segundo sem contar falha; falhas internas e credenciais válidas liberam a reserva sem registrar erro. Reservas abandonadas expiram após dois minutos.
- [x] A terceira falha real inicia `WaitTime` (10 minutos por padrão); resultados atrasados de reservas já admitidas não estendem um bloqueio ativo. Sucesso limpa apenas o contador da conta e mantém histórico IP. Após reset válido de senha, a conta tem exceção de uma hora ao bloqueio compartilhado do IP, sem apagar o histórico de outras contas.
- [x] Respostas de bloqueio mostram o tempo restante e orientação para recuperar a senha; APIs incluem `retry_after_seconds` e `Retry-After`. Respostas de capacidade concorrente pedem retry curto sem sugerir reset. Redis continua fail-closed com HTTP 503; IP usa `IPExtractor` configurado pelo host ou `RemoteAddr`, ignorando XFF não confiável.
- [x] Cobertura com `miniredis`: slots pendentes, limite concorrente, falhas atômicas, cancelamento, expiração de lease, TTL, reset/sucesso, limites por conta/IP, XFF arbitrário e erro de storage; integração em `/login`, `/auth/grant-password/authenticate` e `/auth/jwt/authenticate` inclui usuário inexistente/sem senha, resposta genérica e 403 para contas inativas/bloqueadas.
- **Validação SEC-03 atualizada:** `go test ./... -count=1`, `go test -race ./security -count=1`, `go vet ./...` e `git diff --check` passaram. Cada plugin mantém um client Redis, usa o writer e fecha no evento `close`.
- **Complemento SEC-03:** a revisão também cobriu `/auth/jwt/authenticate` quando `oauth2_jwt` está instalado. O throttle limita slots simultâneos antes da senha em todos os três handlers.
- **Ressalvas SEC-03:** hosts atrás de proxy devem configurar `Echo#IPExtractor` com ranges confiáveis. `AUTH_THROTTLE_REDIS_ADDR_READER` segue ignorado como configuração legada; leitura e escrita usam o writer.

## 5. SEC-04 — política de senha nos pontos de escrita (alta)

**Código:** `AuthController.go` (`SetPasswordBody`, `ChangeOwnPasswordBody`, `ForgotPassword_Process_RequestBody`) e, se preciso, validação reutilizada pelos handlers; testes em `SecurityFindings_test.go`.

- [x] Aplicar `security.ValidateNewPassword` em todos os fluxos HTML/API, ambos os aliases administrativos e reset, com validação final também em `PasswordModel.Generate`. A política exige pelo menos 12 caracteres Unicode, aceita frases-senha/ espaços sem regras de composição, bloqueia correspondências exatas case-insensitive da lista mantida `security/common_passwords.txt`, e rejeita acima de 72 bytes UTF-8 (limite bcrypt) sem truncamento. Autenticação de hashes existentes não aplica a política nova.
- [x] Testar 11/12 caracteres, 72/73 bytes e caracteres multibyte, lista comum, frase-senha sem composição, confirmação divergente e rejeição sem alteração de hash nos fluxos HTML/API/admin aliases/reset; reset inválido preserva token. Confirmar gravação e autenticação de senha forte.
- **Validação SEC-04:** `go test ./security -run '^TestValidateNewPassword' -count=1` — passou. `go test . -run '^TestPassword' -count=1 -v` — passou (inclui fluxos de escrita e hash inalterado). `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-04:** a lista embutida é uma denylist local curada, não uma consulta online nem um corpus completo de todas as credenciais vazadas; mantenedores podem atualizá-la sem dependência externa. Valores recusados não são registrados em logs ou documentação.

## 6. SEC-06 — restringir redirecionamento após reset (média)

**Código:** `AuthController.go` (`ForgotPassword_Process`); teste em `SecurityFindings_test.go`.

- [x] Manter `redirectOnSucess`; aceitar somente caminho local iniciado por uma `/`. Validar também valores decodificados em camadas para rejeitar scheme/authority, `//`, barras invertidas, controles, slash/backslash codificados e formas ambíguas. A rejeição (400) ocorre antes de consultar/gravar senha ou consumir token; destino ausente mantém JSON 200.
- [x] Testar URL absoluta, `//host`, `javascript:`, barras invertidas literais/codificadas, slash codificado e duplamente codificado, CRLF literal/codificado; cada rejeição confirma hash inalterado, token persistente e ausência de `Location`. Caminho local com query reseta a senha e retorna o próprio `Location`; sem destino retorna JSON 200 sem `Location`.
- **Validação SEC-06:** `go test . -run '^TestForgotPasswordRejectsUnsafeRedirectBeforeChangingPasswordOrConsumingToken$' -count=1 -v` — passou. `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-06:** a validação é deliberadamente estrita; destinos relativos sem `/` inicial e URLs externas agora recebem 400. Não foi alterado o nome de campo legado.

## 7. SEC-07 — restringir metadados ACL (baixa)

**Código:** `Controller.go` (`GetUserRolesAndPermissions`), `UserPlugin.go`; teste em `SecurityFindings_test.go`.

- [x] Exigir `IsAuthenticated` (401) e `manage_users` (403) dentro do handler antes de ler/devolver `RolesList`; a resposta admin 200 mantém apenas `roles` e `permissions` para não quebrar o contrato, sem exposição para visitantes.
- [x] Testar a rota HTTP anônima (401) e usuário sem permissão (403), ambos sem nomes/role metadata na resposta; administrador autorizado recebe 200 com exatamente as chaves `roles` e `permissions`.
- **Validação SEC-07:** `go test . -run '^TestACLPermissionMetadataRequiresManageUsers$' -count=1 -v` — passou. `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-07:** `permissions` permanece string vazia no payload existente por compatibilidade; não é preenchida nem exposta a chamadas não autorizadas.

## 8. Encerramento e operação

- [x] Revisar regressões e snapshots. `SecurityFindings_test.go` e qualquer teste com prefixo `TestSecurityReproduction_` não existem nesta árvore; as regressões equivalentes estão em `AuthController_test.go`, `security/loginThrottle_test.go`, `security/password_policy_test.go` e `oauth2_jwt/plugin_test.go`. Os dois snapshots existentes cobrem apenas `GetCurrentUser` autenticado/anônimo, não codificam os comportamentos remediados e permaneceram inalterados.
- [x] Atualizar contratos e guias afetados: authentication, sessions, oauth2-password, oauth2-jwt, user-management e este plano. `security-audit-2026-12.md` foi mantido como registro histórico, sem reescrita.
- [x] Validação final sem cache: `go test ./... -count=1`, `go test -race ./security -count=1`, `go vet ./...` e `git diff --check` passaram. A busca por `TestSecurityReproduction_` não encontrou testes Go; a execução condicional `go test ./... -run '^TestSecurityReproduction_' -count=1` não foi feita porque o prefixo original não foi mantido.
- [x] Registrar conclusão individual e separar código de operação. Os hashes abaixo referem-se às remediações inicialmente commitadas; complementos solicitados posteriormente estão descritos ao final desta seção:

| Achado | Status | Commit(s) de remediação |
| --- | --- | --- |
| SEC-01 — escalada de roles | Corrigido no módulo; cobertura HTTP de escrita genérica e ACL | `18791d6` |
| SEC-02 — cookie de sessão | Corrigido no módulo; login, re-save, logout/expiração e dev HTTP testados | `12fb688` |
| SEC-03 — limite de login | Remediação inicial commitada; complementada nesta atualização com reservas concorrentes, limite canônico conta/IP e respostas com retry | `df90b6f`, `3b03132`, `21a79a4` |
| SEC-04 — política de senha | Corrigido em HTML/API, aliases admin, reset e camada bcrypt | `10c53a4` |
| SEC-05 — vazamento em logs | Corrigido nos logs e erros internos; teste de reset válido/inválido | `34ce812`, `2d963fe` |
| SEC-06 — redirect do reset | Corrigido para caminho local estrito antes de alterar estado | `28a700d` |
| SEC-07 — metadados ACL | Corrigido no handler com 401/403 e resposta admin limitada | `33d969c` |

- [x] Registrar pendências operacionais **fora deste módulo**, não executadas por esta remediação:
  - Operador deve auditar alterações de roles/contas privilegiadas, identificar e remover roles indevidas e investigar eventual escalada (SEC-01).
  - Operador deve revogar sessões e tokens OAuth2 opacos potencialmente afetados e avaliar invalidação de JWTs por expiração ou rotação de chave, considerando impacto em clientes (SEC-02/05).
  - Operador deve procurar URLs/tokens de reset expostos em logs, agregadores e backups, restringir acesso/retenção e invalidar tokens suspeitos; nenhum valor sensível foi copiado para este plano (SEC-05).
  - Operador deve confirmar TLS e credenciais do Redis, disponibilidade do writer de throttle, `GO_ENV=production`, cookies seguros e configuração de `Echo#IPExtractor` com ranges confiáveis no proxy; verificar compatibilidade de clientes com `SameSite=Lax` (SEC-02/03).
  - Operador deve preparar clientes para a política de senha (12 code points, máximo 72 bytes, denylist local) e erros de política; avaliar impacto e atualizar interfaces que consomem `/acl/permission` para autenticação, `manage_users`, 401/403 e o campo `permissions` ainda vazio (SEC-04/07).

**Limite de escopo observado:** o login por código de Facebook (`POST /auth/facebook/app-login-code`) não é um fluxo de senha e segue sem throttle próprio, conforme `docs/facebook-auth/spec.md`; não foi incluído na SEC-03 e requer avaliação/remediação separada se o host precisar de rate limit nesse endpoint.

## Complementos solicitados após a auditoria

- A criação de usuário pelo CRUD genérico persiste `email` como no exemplo de `docs/user-management/guide.md`; atualizações genéricas continuam sem alterar e-mail ou campos de identidade/privilegiados.
- Tokens de recuperação aceitam somente o tipo `resetPassword` e expiram após uma hora. Reset válido invalida sessões de cookie por comparação da versão do hash de senha; sessões antigas sem esse marcador expiram no próximo acesso autenticado após o deploy.
- O reset limpa o bloqueio da conta e concede a ela uma exceção de uma hora ao bloqueio compartilhado do IP, preservando o histórico IP para outras contas.

**Resultado:** as sete classes de achado e os complementos solicitados estão cobertos no código, documentação e regressões listadas; a validação completa passou. Nenhuma ação operacional/deploy/produção foi executada ou verificada. Este resultado não altera o registro histórico em `security-audit-2026-12.md` nem afirma estado de produção.
