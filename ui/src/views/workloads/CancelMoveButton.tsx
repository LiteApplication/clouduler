import { useState } from 'react';
import { api, ApiError } from '../../api/client';
import { Button, useConfirm, useToast } from '../../ds';

/** Phases a move can still be cancelled in; from `switching` on the target owns the instance. */
const CANCELLABLE = ['queued', 'stopping', 'syncing', 'verifying'];

/** Operator cancel: rendered only while a move is queued, stopping, syncing or verifying. */
export function CancelMoveButton({
  instanceId,
  phase,
  isAdmin,
}: {
  instanceId: string;
  phase: string | null;
  isAdmin: boolean;
}) {
  const confirm = useConfirm();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  if (!isAdmin || !phase || !CANCELLABLE.includes(phase)) return null;

  const cancel = async () => {
    const ok = await confirm({
      title: 'Cancel this move?',
      body: 'The instance stays on its current node and is started there again. Data already copied to the target node is kept and speeds up the next move.',
      confirmLabel: 'Cancel move',
      confirmVariant: 'danger',
    });
    if (!ok) return;
    setBusy(true);
    try {
      await api.cancelMigration(instanceId);
      toast(`Cancelled the move of ${instanceId}`);
    } catch (e) {
      toast('Could not cancel the move', { tone: 'danger', body: e instanceof ApiError ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Button size="sm" variant="danger" loading={busy} onClick={cancel}>
      Cancel move
    </Button>
  );
}
