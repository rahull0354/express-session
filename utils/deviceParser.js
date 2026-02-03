import { UAParser } from 'ua-parser-js';

export const parseDeviceInfo = (userAgent) => {
  const parser = new UAParser(userAgent);
  const result = parser.getResult();
  return {
    browser: result.browser.name || 'Unknown',
    os: result.os.name || 'Unknown',
    device: result.device.type || 'desktop',
    browserVersion: result.browser.version || 'Unknown'
  };
};
