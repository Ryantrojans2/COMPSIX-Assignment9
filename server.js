
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { db, User, Project, Task } = require('./database/setup');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

app.use(express.json());

if (!JWT_SECRET) {
    throw new Error('JWT_SECRET is missing from the .env file');
}



function requireAuth(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            error: 'Authentication required. Please provide a Bearer token.'
        });
    }

    const token = authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Token is missing.' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (error) {
        return res.status(401).json({
            error: 'Invalid or expired token.'
        });
    }
}

function requireManager(req, res, next) {
    if (!req.user) {
        return res.status(401).json({ error: 'Authentication required.' });
    }

    if (!['manager', 'admin'].includes(req.user.role)) {
        return res.status(403).json({
            error: 'Access denied. Manager or administrator role required.'
        });
    }

    next();
}

function requireAdmin(req, res, next) {
    if (!req.user) {
        return res.status(401).json({ error: 'Authentication required.' });
    }

    if (req.user.role !== 'admin') {
        return res.status(403).json({
            error: 'Access denied. Administrator role required.'
        });
    }

    next();
}



async function testConnection() {
    try {
        await db.authenticate();
        console.log('Connection to database established successfully.');
    } catch (error) {
        console.error('Unable to connect to the database:', error);
    }
}

testConnection();


app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                error: 'Name, email, and password are required.'
            });
        }

        const existingUser = await User.findOne({ where: { email } });

        if (existingUser) {
            return res.status(400).json({
                error: 'User with this email already exists.'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = await User.create({
            name,
            email,
            password: hashedPassword,
            role: 'employee'
        });

        const token = jwt.sign(
            {
                id: newUser.id,
                name: newUser.name,
                email: newUser.email,
                role: newUser.role
            },
            JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN || '24h' }
        );

        res.status(201).json({
            message: 'User registered successfully.',
            token,
            user: {
                id: newUser.id,
                name: newUser.name,
                email: newUser.email,
                role: newUser.role
            }
        });

    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ error: 'Failed to register user.' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                error: 'Email and password are required.'
            });
        }

        const user = await User.findOne({ where: { email } });

        if (!user) {
            return res.status(401).json({
                error: 'Invalid email or password.'
            });
        }

        const isValidPassword = await bcrypt.compare(
            password,
            user.password
        );

        if (!isValidPassword) {
            return res.status(401).json({
                error: 'Invalid email or password.'
            });
        }

        const token = jwt.sign(
            {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            },
            JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN || '24h' }
        );

        res.json({
            message: 'Login successful.',
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Failed to login.' });
    }
});

app.post('/api/logout', (req, res) => {
    res.json({
        message: 'Logout successful. Please discard your token.'
    });
});



app.get('/api/users/profile', requireAuth, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id, {
            attributes: ['id', 'name', 'email', 'role']
        });

        if (!user) {
            return res.status(404).json({ error: 'User not found.' });
        }

        res.json(user);

    } catch (error) {
        console.error('Profile error:', error);
        res.status(500).json({ error: 'Failed to fetch profile.' });
    }
});

app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
    try {
        const users = await User.findAll({
            attributes: ['id', 'name', 'email', 'role']
        });

        res.json(users);

    } catch (error) {
        console.error('Users error:', error);
        res.status(500).json({ error: 'Failed to fetch users.' });
    }
});


app.get('/api/projects', requireAuth, async (req, res) => {
    try {
        const options = {
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email']
                },
                {
                    model: Task,
                    include: [
                        {
                            model: User,
                            as: 'assignedUser',
                            attributes: ['id', 'name', 'email']
                        }
                    ]
                }
            ]
        };

        if (req.user.role === 'employee') {
            options.include[1].where = {
                assignedUserId: req.user.id
            };
            options.include[1].required = true;
        }

        const projects = await Project.findAll(options);
        res.json(projects);

    } catch (error) {
        console.error('Projects error:', error);
        res.status(500).json({ error: 'Failed to fetch projects.' });
    }
});

app.get('/api/projects/:id', requireAuth, async (req, res) => {
    try {
        const project = await Project.findByPk(req.params.id, {
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email']
                },
                {
                    model: Task,
                    include: [
                        {
                            model: User,
                            as: 'assignedUser',
                            attributes: ['id', 'name', 'email']
                        }
                    ]
                }
            ]
        });

        if (!project) {
            return res.status(404).json({ error: 'Project not found.' });
        }

        if (req.user.role === 'employee') {
            const assignedTasks = project.Tasks.filter(
                task => task.assignedUserId === req.user.id
            );

            if (assignedTasks.length === 0) {
                return res.status(403).json({
                    error: 'You are not assigned to this project.'
                });
            }

            project.Tasks = assignedTasks;
        }

        res.json(project);

    } catch (error) {
        console.error('Project error:', error);
        res.status(500).json({ error: 'Failed to fetch project.' });
    }
});

app.post(
    '/api/projects',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const { name, description, status = 'active' } = req.body;

            if (!name) {
                return res.status(400).json({
                    error: 'Project name is required.'
                });
            }

            const newProject = await Project.create({
                name,
                description,
                status,
                managerId: req.user.id
            });

            res.status(201).json(newProject);

        } catch (error) {
            console.error('Create project error:', error);
            res.status(500).json({ error: 'Failed to create project.' });
        }
    }
);

app.put(
    '/api/projects/:id',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const { name, description, status } = req.body;

            const project = await Project.findByPk(req.params.id);

            if (!project) {
                return res.status(404).json({
                    error: 'Project not found.'
                });
            }

            await project.update({ name, description, status });

            res.json(project);

        } catch (error) {
            console.error('Update project error:', error);
            res.status(500).json({ error: 'Failed to update project.' });
        }
    }
);

app.delete(
    '/api/projects/:id',
    requireAuth,
    requireAdmin,
    async (req, res) => {
        try {
            const project = await Project.findByPk(req.params.id);

            if (!project) {
                return res.status(404).json({
                    error: 'Project not found.'
                });
            }

            await Task.destroy({
                where: { projectId: project.id }
            });

            await project.destroy();

            res.json({ message: 'Project deleted successfully.' });

        } catch (error) {
            console.error('Delete project error:', error);
            res.status(500).json({ error: 'Failed to delete project.' });
        }
    }
);


app.get('/api/projects/:id/tasks', requireAuth, async (req, res) => {
    try {
        const project = await Project.findByPk(req.params.id);

        if (!project) {
            return res.status(404).json({ error: 'Project not found.' });
        }

        const where = { projectId: req.params.id };

        if (req.user.role === 'employee') {
            where.assignedUserId = req.user.id;
        }

        const tasks = await Task.findAll({
            where,
            include: [
                {
                    model: User,
                    as: 'assignedUser',
                    attributes: ['id', 'name', 'email']
                }
            ]
        });

        res.json(tasks);

    } catch (error) {
        console.error('Tasks error:', error);
        res.status(500).json({ error: 'Failed to fetch tasks.' });
    }
});

app.post(
    '/api/projects/:id/tasks',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const {
                title,
                description,
                assignedUserId,
                priority = 'medium'
            } = req.body;

            const project = await Project.findByPk(req.params.id);

            if (!project) {
                return res.status(404).json({
                    error: 'Project not found.'
                });
            }

            if (!title) {
                return res.status(400).json({
                    error: 'Task title is required.'
                });
            }

            if (assignedUserId) {
                const assignedUser = await User.findByPk(assignedUserId);

                if (!assignedUser) {
                    return res.status(404).json({
                        error: 'Assigned user not found.'
                    });
                }
            }

            const newTask = await Task.create({
                title,
                description,
                projectId: project.id,
                assignedUserId,
                priority,
                status: 'pending'
            });

            res.status(201).json(newTask);

        } catch (error) {
            console.error('Create task error:', error);
            res.status(500).json({ error: 'Failed to create task.' });
        }
    }
);


app.put('/api/tasks/:id', requireAuth, async (req, res) => {
    try {
        const task = await Task.findByPk(req.params.id);

        if (!task) {
            return res.status(404).json({ error: 'Task not found.' });
        }

        if (req.user.role === 'employee') {
            if (task.assignedUserId !== req.user.id) {
                return res.status(403).json({
                    error: 'You can only update your own assigned tasks.'
                });
            }

            const { status } = req.body;

            if (!status) {
                return res.status(400).json({
                    error: 'Task status is required.'
                });
            }

            await task.update({ status });

        } else if (['manager', 'admin'].includes(req.user.role)) {
            const { title, description, status, priority, assignedUserId } = req.body;

            await task.update({
                title,
                description,
                status,
                priority,
                assignedUserId
            });
        } else {
            return res.status(403).json({ error: 'Access denied.' });
        }

        res.json(task);

    } catch (error) {
        console.error('Update task error:', error);
        res.status(500).json({ error: 'Failed to update task.' });
    }
});


app.delete(
    '/api/tasks/:id',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const task = await Task.findByPk(req.params.id);

            if (!task) {
                return res.status(404).json({ error: 'Task not found.' });
            }

            await task.destroy();

            res.json({ message: 'Task deleted successfully.' });

        } catch (error) {
            console.error('Delete task error:', error);
            res.status(500).json({ error: 'Failed to delete task.' });
        }
    }
);



if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Server running on port http://localhost:${PORT}`);
    });
}

module.exports = app;

