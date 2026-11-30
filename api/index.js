'use strict';

// Vercel entry: the whole Express app runs as one function.
// Static files in public/ are served by Vercel's CDN before this is hit.
const { createApp } = require('../server/index');

module.exports = createApp();
