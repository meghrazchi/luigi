import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { Icon } from "@/design-system/icon/Icon";

/** Props of {@link LiveBar}. */
export interface LiveBarProps {
  /** The app target's configured name, such as `support-bot-staging`. Never text from the target. */
  targetName: string;
  /** The target's environment, such as `staging` or `production`. */
  environment: string;
  /** Where the live flow is, such as "nothing has been sent yet" or "Run 01M9… running". */
  status: string;
  /** Abort (while running) or "Cancel to sandbox" (before the run); there is no dismiss. */
  action?: { label: string; onAction: () => void };
}

/**
 * The persistent red `LIVE` bar under the top bar (design brief 2.7): shown during the whole live
 * flow and while a viewed live run is running. Not dismissible; it carries the word LIVE and an
 * icon, never colour alone, and a Production badge for production targets.
 */
export function LiveBar({ targetName, environment, status, action }: LiveBarProps) {
  const isProduction = environment === "production";
  return (
    <div
      role="status"
      className="border-b border-crimson-alert bg-crimson-alert/25 px-lg py-sm text-crisp-off-white sm:px-xl"
    >
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-sm text-label-sm font-medium">
        <span className="flex flex-wrap items-center gap-sm">
          <Icon name="sensors" className="text-title-md" />
          <span>
            LIVE · testing a real app: {targetName} ({environment}) · {status}
          </span>
          {isProduction && (
            <Chip tone="danger" shape="tag" icon="factory">
              Production
            </Chip>
          )}
        </span>
        {action !== undefined && (
          <Button variant="danger" onClick={action.onAction}>
            {action.label}
          </Button>
        )}
      </div>
    </div>
  );
}
