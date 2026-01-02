const mongoose=require("mongoose");
const MONGODB_URI = process.env.MONGODB_URI || "mongodb+srv://rayaljomy_db_user:DRWGRRqDasgkvqnU@backenddb.3hhr3v4.mongodb.net/CSV-Users?appName=backendDB";

exports.connect = async() =>{
  try{
    await mongoose.connect(MONGODB_URI);
    console.log("Database connected successfully");

  }catch(error){
    console.error("Database connection failed:", error);
    process.exit(1);
  }
};