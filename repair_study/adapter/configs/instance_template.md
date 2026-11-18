# Security repair task

{{ task }}

<environment>
Repository to fix (your working directory): {{ repo_path }}
Python used by the project's test suite: {{ venv_python }}
</environment>

<rules>
- Fix the vulnerability by editing the project's source code.
- Do not modify tests, test configuration, or build/packaging configuration.
- Hidden security tests verify the fix; they are not available in the container.
- Keep the change minimal and consistent with the project's conventions.
</rules>

<submission>
When the fix is complete and verified, finish with exactly:
echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT
</submission>
