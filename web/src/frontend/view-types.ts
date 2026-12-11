import type { IconNode } from "./types-icons";
import type { AppState } from "./store";

/** Contract every dashboard view implements (default-exported). */
export interface ViewModule {
    id: string;
    title: string;
    subtitle: string;
    icon: IconNode;
    render(state: AppState): string;
    bind?(root: Element): void;
}