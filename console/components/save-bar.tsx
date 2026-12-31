import { Button } from "@/components/ui/button";
import { Notice, type Msg } from "@/components/notice";

/** Follows you down the page while something is unsaved, and says what came of
 *  saving in the place you pressed the button. */
export function SaveBar({
  dirty,
  busy,
  msg,
  onSave,
  onDiscard,
}: {
  dirty: boolean;
  busy: boolean;
  msg: Msg | null;
  onSave: () => void;
  onDiscard: () => void;
}) {
  if (!dirty && !msg) return null;
  return (
    <div className="sticky bottom-4 z-10 flex flex-col gap-2">
      {msg && (
        <div className="bg-card rounded-lg shadow-lg">
          <Notice msg={msg} />
        </div>
      )}
      {dirty && (
        <div className="bg-card flex items-center gap-2 rounded-xl border py-2.5 pr-2.5 pl-[18px] shadow-lg">
          <span className="mr-auto text-[13px] font-medium">Unsaved changes</span>
          <Button variant="ghost" disabled={busy} onClick={onDiscard}>
            Discard
          </Button>
          <Button disabled={busy} onClick={onSave}>
            {busy ? "Saving" : "Save changes"}
          </Button>
        </div>
      )}
    </div>
  );
}
