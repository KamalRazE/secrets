    const express = require("express");
    const bodyParser = require("body-parser");
    //const encrypt = require('mongoose-encryption');
    const ejs = require('ejs');
    const mongoose = require('mongoose');
    const bcrypt = require('bcrypt');
    const jwt = require('jsonwebtoken');
    const cookieParser = require('cookie-parser');
    const validator = require('validator');

   
    const app = express();

    app.set("view engine", "ejs");
    app.use(express.urlencoded({extended: true}));
    app.use(express.static('public'));
    app.use(cookieParser());
    
    require('dotenv').config(); 
    
    // mongoose.connect('mongodb://localhost:27017/secrets');
    mongoose.connect(process.env.MONGO_URI,{
        useNewUrlParser:true,
        useUnifiedTopology:true
    })

    const trySchema = new mongoose.Schema({
        name:{
            type:String,
            required: [true, 'Name is required']
        },
        email:{
            type:String,
            required: [true, 'Email is required'],
            unique:true,
            lowercase:true,
            validate: [validator.isEmail, 'Invalid email format']
        },
        password:{
            type:String,
            required: [true, "Password is required"],
            minlength: 6
        },
        secret:{
            type: String
        }
    });
    
    //const secret = 'thisislittlesecret.';
    //trySchema.plugin(encrypt, {secret:secret, encryptedFields:['password']});

    const User = mongoose.model("User", trySchema);

    const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';
    const saltRounds = 10;
    
    //middleware to check JWT

    function authenticateToken(req,res, next){
        const token = req.cookies.token;
        if(!token) return res.redirect('/login');

        jwt.verify(token, JWT_SECRET, (err, user)=> {
            if(err) {
                res.clearCookie("token");
                return res.redirect("/login");
            }
            req.user = user;
            next();
        });
    }

    app.get('/', function(req, res){
         res.render('home');
    });

     app.get('/register', function(req, res){
        res.render('register');
    } );
    
    app.post('/register', async (req, res)=>{
        try{
        const{name, email, password} = req.body;

        //PW validation
        const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{6,}$/;
        if(!passwordRegex.test(password)){
            return res.status(400).send("Password must contian uppercases, lowercases, number and minimum 6 character long");
        }

        //Hashing PW
        const hashedPassword = await bcrypt.hash(password, saltRounds);

        const newUser = new User({
            name,
            email,
            password: hashedPassword
        });

        await newUser.save();
        res.redirect('/login');       
        }
        catch (err){
            console.log(err);
            res.send("Reg faild");
        }             
    });

    app.get('/login', function(req, res){
         res.render('login');
    });


    app.post('/login', async function(req, res){
        try{
            const{ email, password} = req.body;

            const foundUser = await User.findOne({email});


            if(!foundUser){
                return res.status(404).send('User not found');
            }

            const match = await bcrypt.compare(password, foundUser.password);
            if(!match){ 
                return res.status(401).send('Invalid Password');
            }
        
            //Issue JWT
            const token = jwt.sign(
                { id: foundUser._id, email: foundUser.email},
                JWT_SECRET,
                { expiresIn: "1h" }
            );

            //send HTTPonly cookie
            res.cookie('token', token, {
                httpOnly: true,
                secure: false, // set true if using HTTPS
                sameSite: "strict"
            });
            
            res.redirect("/secrets");
        }  
        catch (err) {
            console.error(err);
            res.status(500).send('Login faild');
        }
    });

    app.get('/secrets', authenticateToken, async (req, res) =>{
        const user = await User.findById(req.user.id);
        res.render('secrets', {user});
    });

    app.post('/submit', authenticateToken, async(req, res) => {
        try{
            const submittedSecret = req.body.secret;
            //find loged user
            const user = await User.findById(req.user.id);

            if(!user){
                return res.status(404).send('user not found');
            }
            user.secret = submittedSecret;
            await user.save();
            
            res.redirect('/secrets');
        } catch (err){
            console.error(err);
            res.status(500).send('Faild to submit secret');
        }
    });

    app.get('/submit', authenticateToken, (req, res) =>{
        res.render('submit');
    });

    app.get('/logout',(req, res) =>{
        res.clearCookie('token');
        res.redirect('/login');
    });

    app.listen(5000, function(){
        console.log("Server started at 5000 port");
    });