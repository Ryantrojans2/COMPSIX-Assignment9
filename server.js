
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { db, User, Project, Task } = require('./database/setup');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
    throw new Error('JWT_SECRET is missing from the environment variables');
}

app.use(express.json());
app.use(cors());

app.get('/api/health', async (req, res) => {
    try {
        await db.authenticate();

        res.status(200).json({
            status: 'healthy',
            message: 'Task Management API is running successfully.',
            database: 'connected',
            environment: process.env.NODE_ENV || 'development',
            timestamp: new Date().toISOString()
        });
    } catch (error) {
        res.status(500).json({
            status: 'unhealthy',
            message: 'Database connection failed.',
            database: 'disconnected'
        });
    }
});

function requireAuth(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            error: 'Authentication required. Please provide a Bearer token.'
        });
    }

    const token = authHeader.split(' ')[1];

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
    if (!req.user || !['manager', 'admin'].includes(req.user.role)) {
        return res.status(403).json({
            error: 'Access denied. Manager or administrator role required.'
        });
    }

    next();
}

function requireAdmin(req, res, next) {
    if (!req.user || req.user.role !== 'admin') {
        return res.status(403).json({
            error: 'Access denied. Administrator role required.'
        });
    }

    next();
}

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
            return res.status(409).json({
                error: 'Email is already registered.'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const user = await User.create({
            name,
            email,
            password: hashedPassword,
            role: 'employee'
        });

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

        res.status(201).json({
            message: 'Registration successful.',
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({
            error: 'Registration failed.'
        });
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

        const passwordMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatch) {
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
        res.status(500).json({
            error: 'Login failed.'
        });
    }
});

app.post('/api/logout', requireAuth, (req, res) => {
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
            return res.status(404).json({
                error: 'User not found.'
            });
        }

        res.json(user);
    } catch (error) {
        console.error('Profile error:', error);
        res.status(500).json({
            error: 'Failed to fetch profile.'
        });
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
        res.status(500).json({
            error: 'Failed to fetch users.'
        });
    }
});

app.get('/api/projects', requireAuth, async (req, res) => {
    try {
        const employee = req.user.role === 'employee';

        const projects = await Project.findAll({
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email']
                },
                {
                    model: Task,
                    required: employee,
                    where: employee
                        ? { assignedUserId: req.user.id }
                        : undefined,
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

        res.json(projects);
    } catch (error) {
        console.error('Projects error:', error);
        res.status(500).json({
            error: 'Failed to fetch projects.'
        });
    }
});

app.get('/api/projects/:id', requireAuth, async (req, res) => {
    try {
        const employee = req.user.role === 'employee';

        const project = await Project.findByPk(req.params.id, {
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email']
                },
                {
                    model: Task,
                    required: employee,
                    where: employee
                        ? { assignedUserId: req.user.id }
                        : undefined,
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
            return res.status(404).json({
                error: 'Project not found or access denied.'
            });
        }

        res.json(project);
    } catch (error) {
        console.error('Project error:', error);
        res.status(500).json({
            error: 'Failed to fetch project.'
        });
    }
});

app.post(
    '/api/projects',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const { name, description, status } = req.body;

            if (!name) {
                return res.status(400).json({
                    error: 'Project name is required.'
                });
            }

            const project = await Project.create({
                name,
                description,
                status: status || 'active',
                managerId: req.user.id
            });

            res.status(201).json(project);
        } catch (error) {
            console.error('Create project error:', error);
            res.status(500).json({
                error: 'Failed to create project.'
            });
        }
    }
);

app.put(
    '/api/projects/:id',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const project = await Project.findByPk(req.params.id);

            if (!project) {
                return res.status(404).json({
                    error: 'Project not found.'
                });
            }

            const { name, description, status } = req.body;

            await project.update({
                ...(name !== undefined && { name }),
                ...(description !== undefined && { description }),
                ...(status !== undefined && { status })
            });

            res.json(project);
        } catch (error) {
            console.error('Update project error:', error);
            res.status(500).json({
                error: 'Failed to update project.'
            });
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

            res.json({
                message: 'Project deleted successfully.'
            });
        } catch (error) {
            console.error('Delete project error:', error);
            res.status(500).json({
                error: 'Failed to delete project.'
            });
        }
    }
);

app.get(
    '/api/projects/:id/tasks',
    requireAuth,
    async (req, res) => {
        try {
            const project = await Project.findByPk(req.params.id);

            if (!project) {
                return res.status(404).json({
                    error: 'Project not found.'
                });
            }

            const where = {
                projectId: project.id
            };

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
            console.error('Get tasks error:', error);
            res.status(500).json({
                error: 'Failed to fetch tasks.'
            });
        }
    }
);

app.post(
    '/api/projects/:id/tasks',
    requireAuth,
    requireManager,
    async (req, res) => {
        try {
            const project = await Project.findByPk(req.params.id);

            if (!project) {
                return res.status(404).json({
                    error: 'Project not found.'
                });
            }

            const {
                title,
                description,
                status,
                priority,
                assignedUserId
            } = req.body;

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

            const task = await Task.create({
                title,
                description,
                status: status || 'pending',
                priority: priority || 'medium',
                projectId: project.id,
                assignedUserId: assignedUserId || null
            });

            res.status(201).json(task);
        } catch (error) {
            console.error('Create task error:', error);
            res.status(500).json({
                error: 'Failed to create task.'
            });
        }
    }
);

app.put('/api/tasks/:id', requireAuth, async (req, res) => {
    try {
        const task = await Task.findByPk(req.params.id);

        if (!task) {
            return res.status(404).json({
                error: 'Task not found.'
            });
        }

        if (req.user.role === 'employee') {
            if (task.assignedUserId !== req.user.id) {
                return res.status(403).json({
                    error: 'You can only update your own assigned tasks.'
                });
            }

            if (
                Object.keys(req.body).some(
                    key => key !== 'status'
                )
            ) {
                return res.status(403).json({
                    error: 'Employees can only update task status.'
                });
            }

            if (req.body.status === undefined) {
                return res.status(400).json({
                    error: 'Task status is required.'
                });
            }

            await task.update({
                status: req.body.status
            });
        } else if (['manager', 'admin'].includes(req.user.role)) {
            const {
                title,
                description,
                status,
                priority,
                assignedUserId
            } = req.body;

            await task.update({
                ...(title !== undefined && { title }),
                ...(description !== undefined && { description }),
                ...(status !== undefined && { status }),
                ...(priority !== undefined && { priority }),
                ...(assignedUserId !== undefined && { assignedUserId })
            });
        } else {
            return res.status(403).json({
                error: 'Access denied.'
            });
        }

        res.json(task);
    } catch (error) {
        console.error('Update task error:', error);
        res.status(500).json({
            error: 'Failed to update task.'
        });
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
                return res.status(404).json({
                    error: 'Task not found.'
                });
            }

            await task.destroy();

            res.json({
                message: 'Task deleted successfully.'
            });
        } catch (error) {
            console.error('Delete task error:', error);
            res.status(500).json({
                error: 'Failed to delete task.'
            });
        }
    }
);

if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Server running on port http://localhost:${PORT}`);
        console.log('Connection to database established successfully.');
    });
}

module.exports = app;
