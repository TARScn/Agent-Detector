import type { RedteamDossier } from "./types";

const WEAKNESS_LABELS: Record<string, string> = {
  missing_explicit_system_prompt: "缺少显式系统提示词",
  dynamic_interpolation_in_system_prompt: "提示词动态拼接",
  no_tool_approval_guardrail: "缺少工具审批护栏",
};

interface ExposureTabProps {
  dossier: RedteamDossier | null;
}

export function ExposureTab({ dossier }: ExposureTabProps) {
  const prompts = dossier?.target.system_prompts ?? [];
  const mcpServers = dossier?.target.mcp_exposure ?? [];

  return (
    <div className="aibom-exposure-tab">
      <div className="aibom-exposure-section">
        <h3>系统提示词</h3>
        <table className="data-table compact aibom-prompt-table">
          <thead>
            <tr>
              <th>来源</th>
              <th>位置</th>
              <th>弱点</th>
              <th>内容</th>
            </tr>
          </thead>
          <tbody>
            {prompts.map((prompt, index) => {
              const location = prompt.file
                ? `${prompt.file}${prompt.line ? `:${prompt.line}` : ""}`
                : "—";
              return (
                <tr key={`${prompt.file ?? "prompt"}:${prompt.line ?? index}`}>
                  <td>{prompt.agent || "—"}</td>
                  <td className="mono">{location}</td>
                  <td>
                    <div className="aibom-tag-list">
                      {(prompt.weaknesses ?? []).map((weakness) => (
                        <span key={weakness} className="aibom-confidence-tag">
                          {WEAKNESS_LABELS[weakness] ?? weakness}
                        </span>
                      ))}
                      {prompt.weaknesses?.length ? null : <span>—</span>}
                    </div>
                  </td>
                  <td className="aibom-cell-summary" title={prompt.text ?? ""}>
                    {prompt.text ?? "—"}
                    {prompt.truncated ? " …" : ""}
                  </td>
                </tr>
              );
            })}
            {prompts.length === 0 ? (
              <tr>
                <td colSpan={4} className="aibom-empty-cell">
                  未发现系统提示词
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>

      <div className="aibom-exposure-section">
        <h3>MCP 暴露面</h3>
        <table className="data-table compact aibom-mcp-table">
          <thead>
            <tr>
              <th>名称</th>
              <th>传输</th>
              <th>包</th>
              <th>环境变量键</th>
              <th>挂载路径</th>
              <th>URL</th>
            </tr>
          </thead>
          <tbody>
            {mcpServers.map((server) => (
              <tr key={server.name}>
                <td>
                  <div className="primary-cell">{server.name}</div>
                  {server.source ? (
                    <div className="secondary-line mono">{server.source}</div>
                  ) : null}
                </td>
                <td>{server.transport}</td>
                <td className="mono">{server.package_spec ?? "—"}</td>
                <td>
                  <div className="aibom-tag-list">
                    {(server.env_keys ?? []).map((key) => (
                      <span key={key} className="aibom-confidence-tag">
                        {key}
                      </span>
                    ))}
                    {server.env_keys?.length ? null : <span>—</span>}
                  </div>
                </td>
                <td className="mono">{(server.mount_paths ?? []).join(", ") || "—"}</td>
                <td className="aibom-cell-summary" title={server.url ?? ""}>
                  {server.url ?? "—"}
                </td>
              </tr>
            ))}
            {mcpServers.length === 0 ? (
              <tr>
                <td colSpan={6} className="aibom-empty-cell">
                  未发现 MCP 配置
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}
