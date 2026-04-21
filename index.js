const { Message, User } = require('../models');

function setupSocket(io) {
  io.on('connection', async (socket) => {
    const userId = socket.user.id;
    const username = socket.user.username;

    // Присоединяем пользователя к его личной комнате для уведомлений
    socket.join(`user:${userId}`);
    console.log(`User connected: ${username} (${userId})`);

    await User.update({ last_seen: new Date() }, { where: { id: userId } });
    io.emit('user-status', { userId, online: true });

    socket.on('join-rooms', (roomIds) => {
      roomIds.forEach(roomId => socket.join(`room:${roomId}`));
    });

    socket.on('send-message', async (data) => {
      console.log('=== СЕРВЕР ПОЛУЧИЛ СООБЩЕНИЕ:', data.content); 
      const { roomId, content, iv, type, fileUrl, fileName, fileId } = data;
      try {
        const message = await Message.create({
          room_id: roomId,
          user_id: userId,
          content,
          iv,
          type: type || 'text',
          file_url: fileUrl,
          file_name: fileName,
          file_id: fileId,
        });
        const user = await User.findByPk(userId, { attributes: ['id', 'username'] });
        io.to(`room:${roomId}`).emit('new-message', {
          id: message.id,
          user: { id: user.id, username: user.username },
          content,
          iv,
          type,
          fileUrl,
          fileName,
          fileId,
          createdAt: message.created_at,
        });
      } catch (err) {
        console.error('Error saving message:', err);
      }
    });

    socket.on('disconnect', async () => {
      console.log(`User disconnected: ${username} (${userId})`);
      await User.update({ last_seen: new Date() }, { where: { id: userId } });
      io.emit('user-status', { userId, online: false });
    });
  });
}

module.exports = { setupSocket };