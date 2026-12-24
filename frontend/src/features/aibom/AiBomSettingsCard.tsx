import { useEffect, useState } from "react";
import { MessagePlugin, Switch } from "tdesign-react";
import { SettingActions, SettingRow } from "../../components/settings";
import { SectionCard, Tag } from "../../components/ui";
import {
  useAibomSettings,
  useUpdateAibomAutoUpdate,
} from "./queries";

export function AiBomSettingsCard() {
  const query = useAibomSettings();
  const update = useUpdateAibomAutoUpdate();
  const [draft, setDraft] = useState<boolean | null>(null);

  const saved = query.data?.auto_update_offline_db ?? false;

  useEffect(() => {
    setDraft(query.data?.auto_update_offline_db ?? false);
  }, [query.data]);

  const current = draft ?? saved;
  const dirty = draft !== null && draft !== saved;
  const restorable = current;

  const save = async () => {
    if (!dirty) return;
    try {
      await update.mutateAsync(current);
      MessagePlugin.success("已保存");
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  return (
    <SectionCard title="AI-BOM" className="card-settings">
      <SettingRow
        label="离线库自动更新"
        hint="每 24 小时更新 OSV 离线漏洞库与 CISA KEV，需联网；仅控制台服务运行期间生效"
        control={
          <Switch
            value={current}
            disabled={query.isLoading || update.isPending}
            aria-label="离线库自动更新"
            onChange={(value) => setDraft(Boolean(value))}
          />
        }
        status={
          query.isError ? (
            <span className="setting-default" title={(query.error as Error).message}>
              读取失败
            </span>
          ) : (
            <>
              {dirty ? (
                <Tag tone="info" dot={false}>
                  已修改
                </Tag>
              ) : null}
              <span className="setting-default">{saved ? "已开启" : "已关闭"}</span>
            </>
          )
        }
      />
      <SettingActions>
        <button
          type="button"
          className="btn btn-primary"
          disabled={!dirty || update.isPending}
          onClick={() => void save()}
        >
          保存
        </button>
        <button
          type="button"
          className="btn btn-ghost"
          disabled={!restorable || update.isPending}
          onClick={() => setDraft(false)}
        >
          恢复默认
        </button>
      </SettingActions>
    </SectionCard>
  );
}
