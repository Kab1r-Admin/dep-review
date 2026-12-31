import { getManagers } from "renovate/dist/modules/manager/index.js";

console.log(JSON.stringify([...getManagers()].filter(([, m]) => m.updateArtifacts).map(([name]) => name)));
