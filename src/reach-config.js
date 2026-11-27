'use strict';
module.exports = {
  prefix: 'zovoSamview',
  triesKey: 'zovoSamview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditServerlessIam', title: 'Audit AWS SAM & Serverless IAM & risks', command: 'zovoSamview.auditServerlessIam' },
    { id: 'diffServerlessConfig', title: 'Compare two SAM or Serverless configs', command: 'zovoSamview.diffServerlessConfig' },
    { id: 'exportServerlessMatrix', title: 'Export Lambda, route & IAM matrix', command: 'zovoSamview.exportServerlessMatrix' },
  ],
};
