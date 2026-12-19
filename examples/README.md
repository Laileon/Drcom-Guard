# 配置和凭据示例 / Configuration and credentials

复制 `config.example.env` 与 `credentials.example.env` 到私有目录，凭据权限设为 `0600`，属主须与实际运行用户一致。示例主机是占位地址。使用已核实的门户参数，首次真实提交前自行确认 HTTP 风险。

`KEY=value` 中等号右边的首尾空格按字面保留。若值的第一个字符是单引号或双引号，解析器要求末尾有同种引号，并移除这一对外层引号。密码本身以引号开头或结尾时，用一对外层引号包住完整值。只有外层一对会被移除，反斜杠无转义作用。纯空白的值会报错。

Copy the samples to a private directory. Set credentials to mode `0600`, owned by the runtime user. Replace the placeholder host with independently verified portal settings.

The value after `=` preserves leading and trailing spaces. If its first character is a quote, the last character must be the matching quote. The parser removes one outer pair. To preserve a quote that is part of the password, enclose the entire password in another pair of quotes. Backslashes are literal. A whitespace-only value is rejected.
