const fs = require('fs');
const fastify = require('fastify')({ logger: false });

fastify.get('/json', async () => ({ hello: 'sandsmith' }));
fastify.get('/file', (request, reply) => {
  reply.type('text/plain').send(fs.createReadStream('/bench/www/held-out.txt'));
});
fastify.post('/echo', async (request) => request.body);

fastify.listen({ port: 8080, host: '0.0.0.0' }, (err) => {
  if (err) { console.error(err); process.exit(1); }
});
