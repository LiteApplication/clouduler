import type { ReactNode } from 'react';
import { Disclosure } from '../ds';

/** The niche settings of a section, folded until asked for. */
export function AdvancedSettings({ children }: { children: ReactNode }) {
  return (
    <Disclosure title="Advanced Settings" className="advanced-settings">
      {children}
    </Disclosure>
  );
}
