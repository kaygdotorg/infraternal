// SPDX-License-Identifier: AGPL-3.0-only
/** Install the extension bridge in the approved product document. */
import { extension, origin } from "./browser";
import { installContentBridge } from "./content-bridge";

installContentBridge(window, document, extension.runtime, origin);
