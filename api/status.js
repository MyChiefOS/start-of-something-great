const { status, send, onlyGet } = require('./_lib');
const launch = require('../launch');

// The two keyed threat services (123): on once Aaron sets each key in Vercel, off until then. Only whether a key is
// set is read here, never its value.
function threatServices(env = process.env) {
  return { google_web_risk: env.WEB_RISK_API_KEY ? 'on' : 'off', abuseipdb: env.ABUSEIPDB_API_KEY ? 'on' : 'off' };
}

// The go-live stage is public (the preview message says so), and showing it lets the uptime monitor and the setup
// run check the live site against the last approved run (D1, S5).
module.exports = (req, res) => {
  if (!onlyGet(req, res)) return;
  send(res, 200, { ...status, stage: launch.stage(), threat_services: threatServices() }, 600);
};
module.exports.threatServices = threatServices;
