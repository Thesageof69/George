require("dotenv").config();
require("./database").connect();

const express = require("express");
const mongoose = require("mongoose");
const User = require("./models/user");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const fs = require("fs");
const path = require("path");
const { count } = require("console");

const app = express();
const PORT = process.env.PORT || 4000;
const csvPath=path.join(__dirname, "users.csv");

app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true}));

function appendUserToCSV(user){
  const line = 
  `\n${user._id},${user.FirstName},${user.LastName},${user.Email}`;
  if(!fs.existsSync(csvPath)){
    const header = "id,FirstName,LastName,Email";
    fs.writeFileSync(csvPath,header + line,'utf-8');
  }else{
    fs.appendFileSync(csvPath,line,'utf-8');
  }
};

function preAuth(req,res,next){
  console.log("preAuth called");
  next();
};

function Auth(req,res,next){
  const token = req.cookies.token;
  if(!token){
    return res.status(401).send("Access Denied.Token does not exist.");
  }try{
    const decoded = jwt.verify(token,process.env.JWT_SECRET);
    req.user = decoded;
    next();
  }catch(error){
    return res.status(401).send("Access Denied.Invalid Token.");
  }
};

function postAuth(req,res,next){
  console.log("postAuth called");
  next();
};

app.get("/", (req,res) => {
  res.send("<h1> Server is Running</h1>");

});

app.post("/register",async(req,res) =>{
  try{
  const {FirstName,LastName,Email,Password} = req.body;
    if(!(FirstName && LastName && Email && Password)){
      return res.status(400).send("All inputs are required");
    }
    const existingUser = await User.findOne({Email })
    if(existingUser){
      res.status(409).send("User Already Exists. Please Login"); 
    }

  const encyptPassword = await bcrypt.hash(Password,10);

  const user = await User.create({
    FirstName,
    LastName,
    Email,
    Password:encyptPassword,
  });

  const token = jwt.sign(
    {id:user._id,Email:user.Email},
    process.env.JWT_SECRET,
    {
      expiresIn:"3h",
    }
  );

  user.token = token;
  await user.save();

  appendUserToCSV(user);
  user.Password=undefined;

  return res.status(201).json({
    success:true,
    message:"User Registered Successfully",
    user,
  });
}catch(error){
  console.log(error);
  return res.status(500).send("Internal Server Error");
}
});

app.post('/login',async(req,res) =>{
  try{
      const{Email,Password} = req.body;
      if(!(Email && Password)){
        return res.status(400).send("Send all Data");
      }
      const user = await User.findOne({Email});
      if(user && (await bcrypt.compare(Password,user.Password))){
        const token = jwt.sign(
          {id:user._id,Email:user.Email},
          process.env.JWT_SECRET,
          {
            expiresIn:"3h",
          }
      );

      user.token=token;
          await user.save();

      user.Password=undefined;

      const option = {
      expires: new Date(Date.now() + 4 * 24 * 60 * 60 * 1000),
      httpOnly: true,
    };
      return res
      .status(200)
      .cookie("token",token,option)
      .json({
        success:true,
        message:"Login Successful", 
        user,
      });
      }
  }catch(error){
    console.log(error);
    return res.status(500).send("Internal Server Error");
}
});

app.get("/users",preAuth,Auth,postAuth,async(req,res) =>{
  try{
    const users = await User.findOne({}).select("-Password -token");
  
    return res.status(200).json({
      success:true,
      count:users.length,
      users,
    });
  }catch(error){
    console.log(error);
    return res.status(500).send("Internal Server Error");
  } 
});

app.get("/profile",Auth, async(req,res) =>{
  try{
    const user = await User.findById(req.user.id).select("-Password");
    if(!user){
      return res.status(404).send("User not found");
    }
    return res.status(200).json({
      success:true,
      user,
    });
  }catch(error){
    console.log(error);
    return res.status(500).send("Internal Server Error");
  }
});

app.put("/update",Auth,async(req,res) =>{
  try{
    const {FirstName,LastName,Email,Password} = req.body;

    const updatedData = {};
    if(FirstName) updatedData.FirstName = FirstName;
    if(LastName) updatedData.LastName = LastName;
    if(Email) updatedData.Email = Email;
    if(Password){
      updatedData.Password = await bcrypt.hash(Password,10);
    }

    let user = await User.findByIdAndUpdate(
      req.user.id,
      {$set: updatedData},
      {new:true}
    ).select("-Password");
    if(!user){
      return res.status(404).send("User not found");
    }
        let token = req.cookies.token;
    if (Email) {
      token = jwt.sign(
        { id: user._id, Email: user.Email },
        process.env.JWT_SECRET,
        { expiresIn: '2h' }
      );
      res.cookie('token', token, {
        expires: new Date(Date.now() + 4 * 24 * 60 * 60 * 1000),
        httpOnly: true,
      });
    }
        res.status(200).json({
      success: true,
      message: 'Profile updated',
      user,
    });
  } catch (err) {
    console.log(err);
    res.status(500).send('Server error');
  }
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});

