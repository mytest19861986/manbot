# Contributing to ManBot

All changes follow the project's MAEP workflow:

1. Work is assigned via an approved task (MAEP-MSG) with an explicit scope.
2. Create a task branch from `develop` using the naming scheme
   `feat/<id>-<slug>`, `fix/<id>-<slug>`, or `refactor/<id>-<slug>`.
3. Commit messages follow `<type>(<scope>): <short description> [TASK-ID]`.
4. Open a Pull Request targeting `develop`. Direct pushes to `main` or
   `develop` are not part of the normal workflow (bootstrap excluded).
5. Never commit secrets, tokens, or personal data. Test execution and merges
   are performed outside the development agent.
